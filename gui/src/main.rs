#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod core;
mod downloader;
mod graph;
mod icons;
mod proc_apps;
mod profile;
mod qr;
mod sysproxy;
mod theme;
mod tray;
mod window_fx;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iced::event::{self, Event, Status};
use iced::keyboard;
use iced::mouse;
use iced::widget::{
    button, canvas, checkbox, column, container, mouse_area, opaque, pick_list, row, rule,
    scrollable, slider, space, stack, text, text_editor, text_input,
};
use iced::{
    clipboard, time, window, Alignment, Color, Element, Font, Length, Padding, Point, Size,
    Subscription, Task, Theme,
};

use core::{
    check_core_version, probe_profile_latency, resolve_core_binary, run_rcore_diagnostic,
    CoreRuntime, DiagnosticKind, LogEntry, LogLevelTag,
};
use downloader::{
    download_core, fetch_exit_geoip, fetch_subscription_http, probe_service_unlocks,
    run_speed_test, ExitGeoInfo, FetchedSubscription,
};
use graph::{format_speed, format_total_bytes, GraphWindow, SpeedGraph, TrafficTracker};
use icons::{filter_icon, toolbar_icon, ToolbarGlyph};
use profile::{
    find_geoshield_poll_choice, find_geoshield_preset_choice, generate_runtime_config,
    parse_bulk_profiles, AppTheme, CoreEngine, GeoShieldPollChoice, GeoShieldPresetChoice,
    PersistedState, Profile, RoutingMode, SubscriptionInfo, SubscriptionItem, SystemProxyMode,
    GEOSHIELD_POLL_CHOICES, GEOSHIELD_PRESET_CHOICES,
};
use tray::{build_window_icon_rgba, TrayAction, TrayController, TrayState};

fn build_window_settings() -> window::Settings {
    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: "rcore-gui".into(),
        ..Default::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = Default::default();

    let icon = window::icon::from_rgba(build_window_icon_rgba(), 64, 64).ok();

    window::Settings {
        size: Size::new(1180.0, 760.0),
        min_size: None,
        max_size: None,
        resizable: true,
        transparent: true,
        exit_on_close_request: false,
        icon,
        platform_specific,
        ..Default::default()
    }
}

pub fn main() -> iced::Result {
    // Install/refresh Linux .desktop entry + 128x128 PNG icon before Iced opens the Wayland
    // window so KDE Plasma immediately shows our custom icon instead of the generic "W".
    window_fx::ensure_desktop_icon();

    // Use `iced::daemon` so closing the window with X actually closes the Wayland/X11/Win32
    // window cleanly while keeping the core & system tray icon running in the background.
    iced::daemon(App::new, App::update, App::view)
        .title(App::title)
        .subscription(App::subscription)
        .theme(App::theme)
        .style(App::window_style)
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
    Connections,
    Diagnostics,
    TrafficGraph,
    RuntimeStats,
}

#[derive(Debug, Clone)]
struct ConnectionEntry {
    destination: String,
    protocol: String,
    outbound: String,
    app: String,
    src_port: Option<u16>,
    from_socket: bool,
    hits: u32,
    last_seen: String,
    failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modal {
    FirstRunSetup,
    CoreManager,
    BasicSettings,
    RoutingSettings,
    TunSettings,
    GeoShieldSettings,
    GroupsManager,
    NewProfile,
    QrCode,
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
    group_menu: Option<(String, Point)>,
    active_modal: Option<Modal>,
    bottom_tab: BottomTab,
    selected_group: String,
    show_search: bool,
    search_query: String,
    new_profile_input: String,
    qr_modal_title: String,
    qr_modal_payload: String,
    qr_modal_matrix: Option<qr::QrMatrix>,
    qr_modal_error: Option<String>,
    sub_name_input: String,
    sub_url_input: String,
    sub_header_input: String,
    editing_sub_idx: Option<usize>,
    edit_sub_name: String,
    edit_sub_url: String,
    edit_sub_header: String,
    socks_port_input: String,
    http_port_input: String,
    geoshield_port_input: String,
    log_filter: LogFilter,
    log_snapshot: Vec<LogEntry>,
    log_editor: text_editor::Content,
    log_editor_dirty: bool,
    diag_editor: text_editor::Content,
    diag_busy: bool,
    connections: Vec<ConnectionEntry>,
    conn_filter: String,
    last_parsed_log_text: Option<String>,
    active_vpn_apps: Vec<proc_apps::AppVpnUsage>,
    port_app_cache: HashMap<u16, String>,
    last_app_scan: Instant,
    opacity_logged: bool,
    active_exit_info: Option<ExitGeoInfo>,
    checking_exit_ids: BTreeSet<u64>,
    checking_unlock_ids: BTreeSet<u64>,
    testing_speed_ids: BTreeSet<u64>,
    peak_down_bps: f64,
    peak_up_bps: f64,
    bottom_panel_ratio: f32,
    dragging_splitter: bool,
    core_versions: [(CoreEngine, String); 3],
    downloading_cores: BTreeSet<u8>,
    updating_subs: BTreeSet<usize>,
    testing_ids: BTreeSet<u64>,
    status_note: String,
    cursor_pos: Point,
    window_size: Size,
    running_profile_id: Option<u64>,
    tray: Option<TrayController>,
    main_window_id: Option<window::Id>,
    window_hidden: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeoShieldQuickProfile {
    MaxPrivacy,
    Balanced,
    Minimal,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    WindowOpened(window::Id),
    OpacityApplied(Option<String>),
    WindowCloseRequested(window::Id),
    ShowWindow,
    HideToTray,
    ExitApp,
    CursorMoved(Point),
    WindowResized(Size),
    ToggleTopMenu(TopMenu),
    ClosePopups,
    OpenModal(Modal),
    CloseModal,
    SwitchBottomTab(BottomTab),
    SetGraphWindow(GraphWindow),
    SelectGroup(String),
    GroupTabLeftClick(String),
    GroupTabRightClick(String),
    OpenGroupMenu(String),
    EditGroupFromMenu(usize),
    CopySubscriptionUrl(usize),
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
    ShowProfileQr(u64),
    ShowSelectedQr,
    ShowSubscriptionQr(usize),
    ExportQrPng,
    QrPngExported(Option<Result<String, String>>),
    ImportQrImage,
    ScanScreenQr,
    QrDecoded(Result<Vec<String>, String>),
    CopyQrPayload,
    SubNameChanged(String),
    SubUrlChanged(String),
    SubHeaderChanged(String),
    AddSubscription,
    StartEditSubscription(usize),
    EditSubNameChanged(String),
    EditSubUrlChanged(String),
    EditSubHeaderChanged(String),
    SaveEditSubscription(bool),
    CancelEditSubscription,
    UpdateSubscription(usize),
    UpdateCurrentGroupSub,
    UpdateAllSubscriptions,
    SubscriptionFetched(usize, Result<FetchedSubscription, String>),
    DeleteSubscription(usize),
    DeleteCurrentGroup,
    OpenExternalUrl(String),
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
    ToggleGeoShield(bool),
    GeoShieldPresetPicked(GeoShieldPresetChoice),
    GeoShieldPollPicked(GeoShieldPollChoice),
    ApplyGeoShieldProfile(GeoShieldQuickProfile),
    GeoShieldPortChanged(String),
    ToggleGeoShieldTz(bool),
    ToggleGeoShieldLocale(bool),
    ToggleGeoShieldLocation(bool),
    ToggleGeoShieldWebRtc(bool),
    ToggleGeoShieldWebRtcStrict(bool),
    ToggleGeoShieldDoh(bool),
    ToggleGeoShieldIpv6(bool),
    ToggleGeoShieldKillSwitch(bool),
    ToggleGeoShieldBridge(bool),
    RestoreGeoShieldOsDefaults,
    GeoShieldRestoreFinished(String),
    ApplyGeoShieldAndRestart,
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
    WindowOpacityChanged(f32),
    LogFilterChanged(LogFilter),
    LogEditorAction(text_editor::Action),
    CopyLogs,
    ClearLogs,
    ConnFilterChanged(String),
    FilterByApp(String),
    ClearConnections,
    CheckExitAndUnlocks,
    ExitGeoFinished(u64, Result<ExitGeoInfo, String>),
    UnlocksFinished(u64, Result<Vec<String>, String>),
    RunSpeedTest,
    SpeedTestFinished(u64, Result<f32, String>),
    DiagEditorAction(text_editor::Action),
    CopyDiag,
    ClearDiag,
    StartSplitterDrag,
    EndSplitterDrag,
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
        runtime.push_log(
            LogLevelTag::Debug,
            format!(
                "[DEBUG] [gui] initialized: os={} core={} log_level={} tun={} sysproxy={} socks={} http={}",
                std::env::consts::OS,
                state.settings.core.binary_name(),
                state.settings.log_level,
                state.settings.system_tun,
                state.settings.system_proxy,
                state.settings.socks_port,
                state.settings.http_port,
            ),
        );

        let socks_port_input = state.settings.socks_port.to_string();
        let http_port_input = state.settings.http_port.to_string();
        let geoshield_port_input = state.settings.geoshield_bridge_port.to_string();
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

        let initial_tray_state = TrayState {
            running: false,
            system_proxy: state.settings.system_proxy,
            system_tun: state.settings.system_tun,
            allow_lan: state.settings.allow_lan,
            routing_mode: state.settings.routing_mode,
            active_profile: None,
        };
        let tray = TrayController::spawn(initial_tray_state);

        let initial_diag = "Select a server and run Real-Delay, WebSocket (WS), TCPing, ICMP Ping, Packet Loss, or Full Diagnostics from the row action bar, right-click menu, or Tools menu.".to_string();
        let initial_logs: Vec<LogEntry> = runtime
            .logs
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        let initial_log_text =
            format_filtered_logs(&initial_logs, LogFilter::All, &state.settings.log_level);

        let (main_id, open_window_task) = window::open(build_window_settings());

        let app = Self {
            state,
            runtime,
            traffic: TrafficTracker::new(),
            graph_window: GraphWindow::TwoMin,
            last_traffic_tick: Instant::now(),
            open_menu: None,
            context_menu: None,
            group_menu: None,
            active_modal,
            bottom_tab: BottomTab::TrafficGraph,
            selected_group: first_group,
            show_search: false,
            search_query: String::new(),
            new_profile_input: String::new(),
            qr_modal_title: String::new(),
            qr_modal_payload: String::new(),
            qr_modal_matrix: None,
            qr_modal_error: None,
            sub_name_input: String::new(),
            sub_url_input: String::new(),
            sub_header_input: "xray".into(),
            editing_sub_idx: None,
            edit_sub_name: String::new(),
            edit_sub_url: String::new(),
            edit_sub_header: String::new(),
            socks_port_input,
            http_port_input,
            geoshield_port_input,
            log_filter: LogFilter::All,
            log_snapshot: initial_logs,
            log_editor: text_editor::Content::with_text(&initial_log_text),
            log_editor_dirty: false,
            diag_editor: text_editor::Content::with_text(&initial_diag),
            diag_busy: false,
            connections: Vec::new(),
            conn_filter: String::new(),
            last_parsed_log_text: None,
            active_vpn_apps: Vec::new(),
            port_app_cache: HashMap::new(),
            last_app_scan: Instant::now() - Duration::from_secs(5),
            opacity_logged: false,
            active_exit_info: None,
            checking_exit_ids: BTreeSet::new(),
            checking_unlock_ids: BTreeSet::new(),
            testing_speed_ids: BTreeSet::new(),
            peak_down_bps: 0.0,
            peak_up_bps: 0.0,
            bottom_panel_ratio: 0.44,
            dragging_splitter: false,
            core_versions,
            downloading_cores: BTreeSet::new(),
            updating_subs: BTreeSet::new(),
            testing_ids: BTreeSet::new(),
            status_note: "Not Running".into(),
            cursor_pos: Point::new(260.0, 200.0),
            window_size: Size::new(1180.0, 760.0),
            running_profile_id: None,
            tray,
            main_window_id: Some(main_id),
            window_hidden: false,
        };

        let init_tasks = Task::batch([
            open_window_task.map(Message::WindowOpened),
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

    fn title(&self, _id: window::Id) -> String {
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

    fn theme(&self, _id: window::Id) -> Theme {
        match self.state.settings.theme {
            AppTheme::TokyoNight => Theme::Dark,
            AppTheme::Dark => Theme::Dark,
            AppTheme::Light => Theme::Light,
        }
    }

    fn window_style(&self, theme: &Theme) -> iced::theme::Style {
        iced::theme::Style {
            background_color: Color::TRANSPARENT,
            text_color: theme.palette().text,
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            time::every(Duration::from_millis(500)).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
            event::listen_with(|ev, status, id| match ev {
                Event::Window(window::Event::Opened { .. }) => Some(Message::WindowOpened(id)),
                Event::Mouse(mouse::Event::CursorMoved { position }) => {
                    Some(Message::CursorMoved(position))
                }
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                    Some(Message::EndSplitterDrag)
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

    fn sync_tray(&mut self) {
        let running = self.runtime.is_running();
        let active_profile = if running {
            self.running_profile_id
                .and_then(|rid| self.state.profiles.iter().find(|p| p.id == rid))
                .map(|p| p.name.clone())
        } else {
            None
        };
        let tray_state = TrayState {
            running,
            system_proxy: self.state.settings.system_proxy,
            system_tun: self.state.settings.system_tun,
            allow_lan: self.state.settings.allow_lan,
            routing_mode: self.state.settings.routing_mode,
            active_profile,
        };
        if let Some(ref mut tray) = self.tray {
            tray.update(tray_state);
        }
    }

    fn exit_completely(&mut self) -> Task<Message> {
        self.runtime.stop_and_wait();
        let _ = sysproxy::disable();
        self.save_state();
        if let Some(tray) = self.tray.take() {
            tray.shutdown();
        }
        iced::exit()
    }

    fn handle_tray_action(&mut self, action: TrayAction) -> Task<Message> {
        match action {
            TrayAction::ShowWindow => self.update(Message::ShowWindow),
            TrayAction::ToggleConnect => self.update(Message::ToggleConnect),
            TrayAction::ToggleSystemProxy => {
                let next = !self.state.settings.system_proxy;
                self.update(Message::ToggleSystemProxy(next))
            }
            TrayAction::ToggleTun => {
                let next = !self.state.settings.system_tun;
                self.update(Message::ToggleTun(next))
            }
            TrayAction::ToggleAllowLan => {
                let next = !self.state.settings.allow_lan;
                self.update(Message::ToggleAllowLan(next))
            }
            TrayAction::SelectRouting(mode) => self.update(Message::RoutingModeSelected(mode)),
            TrayAction::RestartCore => self.update(Message::RestartCore),
            TrayAction::Exit => self.update(Message::ExitApp),
        }
    }

    fn start_selected(&mut self) -> Task<Message> {
        let Some(profile) = self.selected_profile().cloned() else {
            self.status_note = "Select or paste (Ctrl+V) a profile first".into();
            self.runtime
                .push_log(LogLevelTag::Warn, "[gui] no profile selected");
            return Task::none();
        };

        let json_cfg = match generate_runtime_config(&profile, &self.state.settings) {
            Ok(j) => j,
            Err(e) => {
                let msg = format!("Config error: {e}");
                self.status_note = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
                return Task::none();
            }
        };

        self.traffic.reset_session();
        self.peak_down_bps = 0.0;
        self.peak_up_bps = 0.0;
        self.active_exit_info = None;
        self.connections.clear();
        self.active_vpn_apps.clear();
        self.port_app_cache.clear();
        self.last_parsed_log_text = None;

        match self.runtime.start(&profile, &self.state.settings, &json_cfg) {
            Ok(_) => {
                self.running_profile_id = Some(profile.id);
                self.status_note = format!("Running: {}", profile.name);
                if self.state.settings.system_proxy {
                    self.apply_system_proxy(true);
                }
                self.sync_tray();
                let pid = profile.id;
                let http_port = self.state.settings.http_port;
                self.checking_exit_ids.insert(pid);
                Task::perform(
                    async move {
                        tokio::time::sleep(Duration::from_millis(1800)).await;
                        fetch_exit_geoip(http_port)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::ExitGeoFinished(pid, res),
                )
            }
            Err(e) => {
                self.running_profile_id = None;
                let msg = format!("Start failed: {e}");
                self.status_note = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
                self.sync_tray();
                Task::none()
            }
        }
    }

    fn stop_active(&mut self) {
        self.runtime.stop();
        self.running_profile_id = None;
        self.active_exit_info = None;
        self.active_vpn_apps.clear();
        self.port_app_cache.clear();
        if self.state.settings.system_proxy {
            self.apply_system_proxy(false);
        }
        self.status_note = "Not Running".into();
        self.save_state();
        self.sync_tray();
    }

    fn apply_system_proxy(&self, enable: bool) {
        let http_is_mixed = self.state.settings.core != CoreEngine::Xray;
        let res = if enable {
            sysproxy::enable(
                self.state.settings.system_proxy_mode,
                self.state.settings.http_port,
                self.state.settings.socks_port,
                http_is_mixed,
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

    fn rebuild_log_editor(&mut self) {
        let content = format_filtered_logs(
            &self.log_snapshot,
            self.log_filter,
            &self.state.settings.log_level,
        );
        self.log_editor = text_editor::Content::with_text(&content);
        self.log_editor_dirty = false;
    }

    fn sync_logs_if_visible(&mut self) {
        if self.window_hidden || self.bottom_tab != BottomTab::Logs {
            return;
        }
        let mut logs_changed = false;
        if let Ok(q) = self.runtime.logs.lock() {
            if q.len() != self.log_snapshot.len()
                || q.back().map(|e| e.text.as_str())
                    != self.log_snapshot.last().map(|e| e.text.as_str())
            {
                self.log_snapshot = q.iter().cloned().collect();
                logs_changed = true;
            }
        }
        if logs_changed || self.log_editor_dirty {
            self.rebuild_log_editor();
        }
    }

    fn sync_connections_from_logs(&mut self) -> bool {
        let new_lines: Vec<String> = {
            let Ok(q) = self.runtime.logs.lock() else {
                return false;
            };
            let Some(back) = q.back() else {
                return false;
            };
            if self.last_parsed_log_text.as_deref() == Some(back.text.as_str()) {
                return false;
            }
            let mut collected = Vec::new();
            for entry in q.iter().rev() {
                if self.last_parsed_log_text.as_deref() == Some(entry.text.as_str()) {
                    break;
                }
                collected.push(entry.text.clone());
            }
            collected.reverse();
            self.last_parsed_log_text = Some(back.text.clone());
            collected
        };

        let mut had_unresolved_port = false;
        for line in new_lines {
            if let Some(mut parsed) = parse_connection_log(&line) {
                if parsed.app.is_empty() {
                    if let Some(sp) = parsed.src_port {
                        if let Some(app) = self.port_app_cache.get(&sp) {
                            parsed.app = app.clone();
                        } else {
                            had_unresolved_port = true;
                        }
                    }
                }
                // If a log line matches an earlier generic OS-socket row for the same source port,
                // upgrade that row in place with the real target domain/IP & outbound tag.
                if let Some(sp) = parsed.src_port {
                    if let Some(pos) = self
                        .connections
                        .iter()
                        .position(|c| c.from_socket && c.src_port == Some(sp))
                    {
                        let old = self.connections.remove(pos);
                        if parsed.app.is_empty() && !old.app.is_empty() {
                            parsed.app = old.app;
                        }
                    }
                }
                if let Some(pos) = self.connections.iter().position(|c| {
                    !c.from_socket
                        && c.destination == parsed.destination
                        && c.protocol == parsed.protocol
                        && c.outbound == parsed.outbound
                        && (c.app == parsed.app || c.app.is_empty() || parsed.app.is_empty())
                }) {
                    let mut existing = self.connections.remove(pos);
                    existing.hits = existing.hits.saturating_add(1);
                    existing.last_seen = parsed.last_seen;
                    existing.failed = parsed.failed;
                    if existing.app.is_empty() && !parsed.app.is_empty() {
                        existing.app = parsed.app;
                    }
                    if parsed.src_port.is_some() {
                        existing.src_port = parsed.src_port;
                    }
                    self.connections.insert(0, existing);
                } else {
                    self.connections.insert(0, parsed);
                    if self.connections.len() > 200 {
                        self.connections.truncate(200);
                    }
                }
            }
        }
        had_unresolved_port
    }

    fn sync_vpn_apps_if_needed(&mut self, running: bool, force: bool) {
        if !running {
            if !self.active_vpn_apps.is_empty() || !self.port_app_cache.is_empty() {
                self.active_vpn_apps.clear();
                self.port_app_cache.clear();
            }
            return;
        }
        let min_interval = if force {
            Duration::from_millis(350)
        } else if self.bottom_tab == BottomTab::Connections {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(2)
        };
        if self.window_hidden || self.last_app_scan.elapsed() < min_interval {
            return;
        }
        self.last_app_scan = Instant::now();
        let snap = proc_apps::scan_vpn_apps(
            self.state.settings.socks_port,
            self.state.settings.http_port,
            self.state.settings.system_tun,
            self.runtime.core_pid(),
        );
        self.active_vpn_apps = snap.active_apps;
        if self.port_app_cache.len() + snap.port_to_app.len() > 256 {
            self.port_app_cache = snap.port_to_app;
        } else {
            self.port_app_cache.extend(snap.port_to_app);
        }
        for c in &mut self.connections {
            if c.app.is_empty() {
                if let Some(sp) = c.src_port {
                    if let Some(app) = self.port_app_cache.get(&sp) {
                        c.app = app.clone();
                    }
                }
            }
        }

        // Also surface apps observed on recent logged TUN/proxy connections (e.g., Windows UDP/QUIC
        // bound to 0.0.0.0 whose source port matched in `port_app_cache`) if not already listed.
        let mut seen_apps: HashMap<String, usize> = self
            .active_vpn_apps
            .iter()
            .enumerate()
            .map(|(i, a)| (a.app_name.clone(), i))
            .collect();
        for c in self.connections.iter().take(48) {
            if !c.app.is_empty() && !seen_apps.contains_key(&c.app) {
                let idx = self.active_vpn_apps.len();
                seen_apps.insert(c.app.clone(), idx);
                self.active_vpn_apps.push(proc_apps::AppVpnUsage {
                    app_name: c.app.clone(),
                    connections: c.hits.max(1) as usize,
                });
            }
        }
        self.active_vpn_apps.truncate(32);

        // Ensure every live active VPN app socket is visible in the Connections tab immediately
        // (even before/without per-connection core logs, e.g., when log_level is warn/error or using xray).
        let now_str = current_hms_utc();
        for sock in snap.active_sockets {
            let already_logged = self
                .connections
                .iter()
                .any(|c| !c.from_socket && c.src_port == Some(sock.src_port));
            if already_logged {
                continue;
            }
            if let Some(existing) = self
                .connections
                .iter_mut()
                .find(|c| c.from_socket && c.src_port == Some(sock.src_port))
            {
                existing.last_seen = now_str.clone();
                if existing.app.is_empty() {
                    existing.app = sock.app_name;
                }
            } else {
                self.connections.insert(
                    0,
                    ConnectionEntry {
                        destination: sock.destination,
                        protocol: sock.protocol,
                        outbound: sock.outbound,
                        app: sock.app_name,
                        src_port: Some(sock.src_port),
                        from_socket: true,
                        hits: 1,
                        last_seen: now_str.clone(),
                        failed: false,
                    },
                );
                if self.connections.len() > 200 {
                    self.connections.truncate(200);
                }
            }
        }
    }

    fn set_diag_output(&mut self, out: String) {
        self.diag_editor = text_editor::Content::with_text(&out);
    }

    fn spawn_diagnostic(&mut self, profile: Profile, kind: DiagnosticKind) -> Task<Message> {
        self.testing_ids.insert(profile.id);
        self.diag_busy = true;
        self.bottom_tab = BottomTab::Diagnostics;
        self.set_diag_output(format!(
            "Running {} on {} ({}:{})...",
            kind.label(),
            profile.name,
            profile.address,
            profile.port
        ));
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
                self.sync_logs_if_visible();
                let running = self.runtime.is_running();
                self.sync_vpn_apps_if_needed(running, false);
                if self.sync_connections_from_logs() {
                    self.sync_vpn_apps_if_needed(running, true);
                }
                if self.last_traffic_tick.elapsed() >= Duration::from_secs(1) {
                    self.last_traffic_tick = Instant::now();
                    let (d_down, d_up) = self.traffic.sample(
                        running,
                        self.state.settings.system_tun,
                        self.runtime.core_pid(),
                    );
                    if running {
                        if self.traffic.current_down_bps > self.peak_down_bps {
                            self.peak_down_bps = self.traffic.current_down_bps;
                        }
                        if self.traffic.current_up_bps > self.peak_up_bps {
                            self.peak_up_bps = self.traffic.current_up_bps;
                        }
                    }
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
                    self.active_exit_info = None;
                    self.status_note = "Not Running".into();
                    if self.state.settings.system_proxy {
                        self.apply_system_proxy(false);
                    }
                }
                self.sync_tray();
                let tray_actions = self
                    .tray
                    .as_ref()
                    .map(|t| t.poll_actions())
                    .unwrap_or_default();
                if !tray_actions.is_empty() {
                    let mut tasks = Vec::with_capacity(tray_actions.len());
                    for act in tray_actions {
                        tasks.push(self.handle_tray_action(act));
                    }
                    return Task::batch(tasks);
                }
                Task::none()
            }
            Message::WindowOpened(id) => {
                self.main_window_id = Some(id);
                window_fx::apply_window_opacity(id, self.state.settings.window_opacity)
                    .map(Message::OpacityApplied)
            }
            Message::OpacityApplied(info) => {
                if let Some(msg) = info {
                    if !self.opacity_logged {
                        self.opacity_logged = true;
                        self.runtime
                            .push_log(LogLevelTag::Info, format!("[ui] {msg}"));
                    }
                }
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.tray.is_some() {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.group_menu = None;
                    self.window_hidden = true;
                    self.main_window_id = None;
                    window_fx::reset_window_opacity_state();
                    window::close(id)
                } else {
                    self.exit_completely()
                }
            }
            Message::ShowWindow => {
                self.window_hidden = false;
                self.sync_logs_if_visible();
                if let Some(id) = self.main_window_id {
                    Task::batch([
                        window::gain_focus(id),
                        window_fx::apply_window_opacity(id, self.state.settings.window_opacity)
                            .map(Message::OpacityApplied),
                    ])
                } else {
                    let (new_id, open_task) = window::open(build_window_settings());
                    self.main_window_id = Some(new_id);
                    open_task.map(Message::WindowOpened)
                }
            }
            Message::HideToTray => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                if let Some(id) = self.main_window_id {
                    if self.tray.is_some() {
                        self.window_hidden = true;
                        self.main_window_id = None;
                        window_fx::reset_window_opacity_state();
                        return window::close(id);
                    }
                }
                Task::none()
            }
            Message::ExitApp => self.exit_completely(),
            Message::CursorMoved(p) => {
                self.cursor_pos = p;
                if self.dragging_splitter {
                    let usable_h = (self.window_size.height - 150.0).max(200.0);
                    let bottom_h = (self.window_size.height - 28.0 - p.y).clamp(90.0, usable_h - 90.0);
                    self.bottom_panel_ratio = (bottom_h / usable_h).clamp(0.15, 0.78);
                }
                Task::none()
            }
            Message::StartSplitterDrag => {
                self.dragging_splitter = true;
                Task::none()
            }
            Message::EndSplitterDrag => {
                self.dragging_splitter = false;
                Task::none()
            }
            Message::WindowResized(sz) => {
                self.window_size = sz;
                Task::none()
            }
            Message::ToggleTopMenu(menu) => {
                self.context_menu = None;
                self.group_menu = None;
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
                self.group_menu = None;
                Task::none()
            }
            Message::OpenModal(m) => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                self.active_modal = Some(m);
                Task::none()
            }
            Message::CloseModal => {
                if self.active_modal == Some(Modal::FirstRunSetup) {
                    self.state.settings.setup_completed = true;
                    self.save_state();
                }
                self.editing_sub_idx = None;
                self.qr_modal_matrix = None;
                self.qr_modal_payload.clear();
                self.qr_modal_title.clear();
                self.qr_modal_error = None;
                self.active_modal = None;
                Task::none()
            }
            Message::SwitchBottomTab(t) => {
                self.bottom_tab = t;
                if t == BottomTab::Logs {
                    self.log_editor_dirty = true;
                    self.sync_logs_if_visible();
                }
                Task::none()
            }
            Message::SetGraphWindow(w) => {
                self.graph_window = w;
                Task::none()
            }
            Message::SelectGroup(g) => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                self.selected_group = g;
                Task::none()
            }
            Message::GroupTabLeftClick(g) => {
                self.open_menu = None;
                self.context_menu = None;
                if self.selected_group == g {
                    if self
                        .group_menu
                        .as_ref()
                        .map(|(cur, _)| cur == &g)
                        .unwrap_or(false)
                    {
                        self.group_menu = None;
                    } else {
                        self.group_menu = Some((g, self.cursor_pos));
                    }
                } else {
                    self.group_menu = None;
                    self.selected_group = g;
                }
                Task::none()
            }
            Message::GroupTabRightClick(g) | Message::OpenGroupMenu(g) => {
                self.open_menu = None;
                self.context_menu = None;
                self.selected_group = g.clone();
                self.group_menu = Some((g, self.cursor_pos));
                Task::none()
            }
            Message::EditGroupFromMenu(idx) => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                if let Some(sub) = self.state.subscriptions.get(idx) {
                    self.editing_sub_idx = Some(idx);
                    self.edit_sub_name = sub.name.clone();
                    self.edit_sub_url = sub.url.clone();
                    self.edit_sub_header = sub.header.clone();
                    self.active_modal = Some(Modal::GroupsManager);
                }
                Task::none()
            }
            Message::CopySubscriptionUrl(idx) => {
                self.group_menu = None;
                if let Some(sub) = self.state.subscriptions.get(idx) {
                    if !sub.url.trim().is_empty() {
                        let url = sub.url.clone();
                        self.status_note = format!("Copied subscription URL for '{}'", sub.name);
                        return clipboard::write(url);
                    }
                }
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
                self.group_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                Task::none()
            }
            Message::RowDoubleClick(id) => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                self.start_selected()
            }
            Message::RowRightClick(id) | Message::OpenRowMenu(id) => {
                self.open_menu = None;
                self.group_menu = None;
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
                    return clipboard::write(raw);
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
            Message::ShowProfileQr(id) => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(p) = self.state.profiles.iter().find(|x| x.id == id).cloned() else {
                    return Task::none();
                };
                self.open_qr_modal(format!("{} [{}]", p.name, p.protocol), p.raw);
                Task::none()
            }
            Message::ShowSelectedQr => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(p) = self.selected_profile().cloned() else {
                    self.status_note = "Select a profile first to show its QR code".into();
                    return Task::none();
                };
                self.open_qr_modal(format!("{} [{}]", p.name, p.protocol), p.raw);
                Task::none()
            }
            Message::ShowSubscriptionQr(idx) => {
                self.open_menu = None;
                self.context_menu = None;
                self.group_menu = None;
                let Some(sub) = self.state.subscriptions.get(idx).cloned() else {
                    return Task::none();
                };
                if sub.url.trim().is_empty() {
                    self.status_note = format!("Group '{}' has no subscription URL", sub.name);
                    return Task::none();
                }
                self.open_qr_modal(format!("Subscription: {}", sub.name), sub.url);
                Task::none()
            }
            Message::ExportQrPng => {
                let Some(matrix) = self.qr_modal_matrix.clone() else {
                    return Task::none();
                };
                let default_name = sanitize_filename(&self.qr_modal_title);
                Task::perform(
                    async move {
                        let handle = rfd::AsyncFileDialog::new()
                            .set_title("Export QR Code as PNG")
                            .set_file_name(&format!("{default_name}.png"))
                            .add_filter("PNG Image", &["png"])
                            .save_file()
                            .await?;
                        let path = handle.path().to_path_buf();
                        let res = tokio::task::spawn_blocking(move || {
                            qr::export_qr_png(&matrix, &path)
                                .map(|()| path.display().to_string())
                                .map_err(|e| format!("{e:#}"))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()));
                        Some(res)
                    },
                    Message::QrPngExported,
                )
            }
            Message::QrPngExported(opt) => {
                if let Some(res) = opt {
                    match res {
                        Ok(path) => {
                            self.status_note = format!("Exported QR PNG to {path}");
                            self.runtime
                                .push_log(LogLevelTag::Info, format!("[qr] {}", self.status_note));
                        }
                        Err(e) => {
                            self.status_note = format!("QR export failed: {e}");
                            self.runtime
                                .push_log(LogLevelTag::Error, format!("[qr] {}", self.status_note));
                        }
                    }
                }
                Task::none()
            }
            Message::CopyQrPayload => {
                if !self.qr_modal_payload.is_empty() {
                    self.status_note = "Copied QR payload to clipboard".into();
                    return clipboard::write(self.qr_modal_payload.clone());
                }
                Task::none()
            }
            Message::ImportQrImage => {
                self.open_menu = None;
                self.context_menu = None;
                Task::perform(
                    async {
                        let Some(handle) = rfd::AsyncFileDialog::new()
                            .set_title("Import QR Code from Image")
                            .add_filter("Images", &["png", "jpg", "jpeg", "webp", "bmp"])
                            .pick_file()
                            .await
                        else {
                            return Ok(Vec::new());
                        };
                        let path = handle.path().to_path_buf();
                        tokio::task::spawn_blocking(move || {
                            let bytes = std::fs::read(&path)
                                .map_err(|e| format!("reading {}: {e}", path.display()))?;
                            qr::decode_qr_from_bytes(&bytes).map_err(|e| format!("{e:#}"))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::QrDecoded,
                )
            }
            Message::ScanScreenQr => {
                self.open_menu = None;
                self.context_menu = None;
                self.status_note = "Scanning screen for QR code...".into();
                Task::perform(
                    async {
                        tokio::task::spawn_blocking(|| {
                            qr::scan_screen_qr().map_err(|e| format!("{e:#}"))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::QrDecoded,
                )
            }
            Message::QrDecoded(res) => {
                match res {
                    Ok(items) if items.is_empty() => {
                        // User cancelled file dialog
                    }
                    Ok(items) => {
                        let joined = items.join("\n");
                        let grp = self.selected_group.clone();
                        let added = self.import_text_into_group(&joined, &grp);
                        if added > 0 {
                            self.status_note =
                                format!("Imported {added} profile(s) from QR code into '{grp}'");
                            self.runtime
                                .push_log(LogLevelTag::Info, format!("[qr] {}", self.status_note));
                            if self.active_modal == Some(Modal::NewProfile) {
                                self.active_modal = None;
                            }
                        } else if let Some(sub_url) = items
                            .iter()
                            .find(|s| s.starts_with("http://") || s.starts_with("https://"))
                        {
                            self.sub_url_input = sub_url.clone();
                            self.active_modal = Some(Modal::GroupsManager);
                            self.status_note =
                                "QR decoded subscription URL — click + Add to import".into();
                            self.runtime.push_log(
                                LogLevelTag::Info,
                                format!("[qr] decoded subscription URL: {sub_url}"),
                            );
                        } else {
                            self.status_note =
                                "QR code decoded, but did not contain a supported proxy link or URL"
                                    .into();
                            self.runtime
                                .push_log(LogLevelTag::Warn, format!("[qr] {}", self.status_note));
                        }
                    }
                    Err(e) => {
                        self.status_note = format!("QR scan failed: {e}");
                        self.runtime
                            .push_log(LogLevelTag::Warn, format!("[qr] {}", self.status_note));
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
                    info: None,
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
            Message::StartEditSubscription(idx) => {
                if let Some(sub) = self.state.subscriptions.get(idx) {
                    self.editing_sub_idx = Some(idx);
                    self.edit_sub_name = sub.name.clone();
                    self.edit_sub_url = sub.url.clone();
                    self.edit_sub_header = sub.header.clone();
                }
                Task::none()
            }
            Message::EditSubNameChanged(v) => {
                self.edit_sub_name = v;
                Task::none()
            }
            Message::EditSubUrlChanged(v) => {
                self.edit_sub_url = v;
                Task::none()
            }
            Message::EditSubHeaderChanged(v) => {
                self.edit_sub_header = v;
                Task::none()
            }
            Message::CancelEditSubscription => {
                self.editing_sub_idx = None;
                Task::none()
            }
            Message::SaveEditSubscription(also_update) => {
                if let Some(idx) = self.editing_sub_idx {
                    let updated = if let Some(sub) = self.state.subscriptions.get_mut(idx) {
                        let old_name = sub.name.clone();
                        let new_name = {
                            let t = self.edit_sub_name.trim();
                            if t.is_empty() {
                                old_name.clone()
                            } else {
                                t.to_string()
                            }
                        };
                        let new_url = self.edit_sub_url.trim().to_string();
                        let new_header = {
                            let h = self.edit_sub_header.trim();
                            if h.is_empty() {
                                "xray".to_string()
                            } else {
                                h.to_string()
                            }
                        };
                        let url_changed = sub.url != new_url;
                        sub.name = new_name.clone();
                        sub.url = new_url.clone();
                        sub.header = new_header;
                        if url_changed {
                            sub.info = None;
                        }
                        Some((old_name, new_name, new_url))
                    } else {
                        None
                    };

                    self.editing_sub_idx = None;
                    if let Some((old_name, new_name, new_url)) = updated {
                        if old_name != new_name {
                            for p in &mut self.state.profiles {
                                if p.group == old_name {
                                    p.group = new_name.clone();
                                }
                            }
                            if self.selected_group == old_name {
                                self.selected_group = new_name.clone();
                            }
                        }
                        self.status_note = format!("Saved group '{new_name}'");
                        self.runtime.push_log(
                            LogLevelTag::Info,
                            format!("[sub] updated group settings for '{new_name}'"),
                        );
                        self.save_state();
                        if also_update
                            && (new_url.starts_with("http://") || new_url.starts_with("https://"))
                        {
                            return self.update(Message::UpdateSubscription(idx));
                        }
                    }
                }
                Task::none()
            }
            Message::UpdateSubscription(idx) => {
                self.open_menu = None;
                self.group_menu = None;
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
                    Ok(fetched) => {
                        if let Some(ref info) = fetched.info {
                            if let Some(slot) = self.state.subscriptions.get_mut(idx) {
                                slot.info = Some(info.clone());
                            }
                        }
                        let group = sub.name.clone();
                        let mut next_id = self.state.next_id.max(1);
                        let parsed = parse_bulk_profiles(&fetched.body, &group, &mut next_id);
                        if parsed.is_empty() {
                            let msg = format!(
                                "Subscription '{}' returned 0 supported nodes (try header 'xray' or 'sing-box')",
                                sub.name
                            );
                            self.status_note = msg.clone();
                            self.runtime.push_log(LogLevelTag::Warn, format!("[sub] {msg}"));
                            self.save_state();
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
                    if let Some(ei) = self.editing_sub_idx {
                        if ei == idx {
                            self.editing_sub_idx = None;
                        } else if ei > idx {
                            self.editing_sub_idx = Some(ei - 1);
                        }
                    }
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
                self.group_menu = None;
                let g = self.selected_group.clone();
                if g == "Default" {
                    self.state.profiles.retain(|p| p.group != "Default");
                    self.status_note = "Cleared all profiles in Default group".into();
                } else {
                    self.state.profiles.retain(|p| p.group != g);
                    self.state.subscriptions.retain(|s| s.name != g);
                    self.editing_sub_idx = None;
                    self.selected_group = "Default".into();
                    self.status_note = format!("Deleted group '{g}'");
                }
                self.save_state();
                Task::none()
            }
            Message::OpenExternalUrl(url) => {
                match open_external_url(&url) {
                    Ok(()) => {
                        self.status_note = format!("Opened {url}");
                    }
                    Err(e) => {
                        self.status_note = format!("Failed opening URL: {e}");
                        self.runtime.push_log(
                            LogLevelTag::Warn,
                            format!("[gui] failed opening URL '{url}': {e}"),
                        );
                    }
                }
                Task::none()
            }
            Message::ConnectProfile(id) => {
                self.open_menu = None;
                self.context_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                self.start_selected()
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
                self.start_selected()
            }
            Message::ToggleConnect => {
                self.open_menu = None;
                self.context_menu = None;
                if self.runtime.is_running() {
                    self.stop_active();
                    Task::none()
                } else {
                    self.start_selected()
                }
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
                self.set_diag_output(out.clone());
                if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == id) {
                    if !matches!(
                        kind,
                        DiagnosticKind::Info
                            | DiagnosticKind::GeoShieldCheck
                            | DiagnosticKind::GeoShieldRestore
                    ) {
                        p.latency_ms = ms;
                    }
                    if let Some(b) = badge.clone() {
                        p.test_result = Some(b);
                    }
                }
                self.runtime.push_log(
                    if ms.is_some()
                        || matches!(
                            kind,
                            DiagnosticKind::Info
                                | DiagnosticKind::GeoShieldCheck
                                | DiagnosticKind::GeoShieldRestore
                        )
                    {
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
                self.group_menu = None;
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
                self.group_menu = None;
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
                    return self.start_selected();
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
                    return self.start_selected();
                }
                Task::none()
            }
            Message::ToggleTun(enabled) => {
                self.state.settings.system_tun = enabled;
                self.save_state();
                if self.runtime.is_running() {
                    return self.start_selected();
                }
                Task::none()
            }
            Message::ToggleGeoShield(enabled) => {
                self.state.settings.geoshield_enabled = enabled;
                self.save_state();
                if enabled && self.state.settings.core != CoreEngine::Rcore {
                    self.runtime.push_log(
                        LogLevelTag::Warn,
                        "[geoshield] Built-in GeoShield requires the `rcore` core engine (switch Core to rcore in Core Manager)",
                    );
                }
                if self.runtime.is_running() {
                    return self.start_selected();
                }
                Task::none()
            }
            Message::GeoShieldPresetPicked(choice) => {
                self.state.settings.geoshield_preset = choice.id.to_string();
                self.save_state();
                Task::none()
            }
            Message::GeoShieldPollPicked(choice) => {
                self.state.settings.geoshield_poll_secs = choice.secs;
                self.save_state();
                Task::none()
            }
            Message::ApplyGeoShieldProfile(preset_prof) => {
                self.state.settings.geoshield_enabled = true;
                match preset_prof {
                    GeoShieldQuickProfile::MaxPrivacy => {
                        self.state.settings.geoshield_sync_tz = true;
                        self.state.settings.geoshield_sync_locale = true;
                        self.state.settings.geoshield_spoof_location = true;
                        self.state.settings.geoshield_webrtc = true;
                        self.state.settings.geoshield_webrtc_strict = true;
                        self.state.settings.geoshield_doh = true;
                        self.state.settings.geoshield_block_ipv6 = true;
                        self.state.settings.geoshield_kill_switch = true;
                        self.state.settings.geoshield_bridge_enabled = true;
                    }
                    GeoShieldQuickProfile::Balanced => {
                        self.state.settings.geoshield_sync_tz = true;
                        self.state.settings.geoshield_sync_locale = false;
                        self.state.settings.geoshield_spoof_location = true;
                        self.state.settings.geoshield_webrtc = true;
                        self.state.settings.geoshield_webrtc_strict = false;
                        self.state.settings.geoshield_doh = true;
                        self.state.settings.geoshield_block_ipv6 = true;
                        self.state.settings.geoshield_kill_switch = true;
                        self.state.settings.geoshield_bridge_enabled = true;
                    }
                    GeoShieldQuickProfile::Minimal => {
                        self.state.settings.geoshield_sync_tz = true;
                        self.state.settings.geoshield_sync_locale = false;
                        self.state.settings.geoshield_spoof_location = false;
                        self.state.settings.geoshield_webrtc = false;
                        self.state.settings.geoshield_webrtc_strict = false;
                        self.state.settings.geoshield_doh = true;
                        self.state.settings.geoshield_block_ipv6 = false;
                        self.state.settings.geoshield_kill_switch = false;
                        self.state.settings.geoshield_bridge_enabled = true;
                    }
                }
                self.save_state();
                Task::none()
            }
            Message::GeoShieldPortChanged(v) => {
                self.geoshield_port_input = v.clone();
                if let Ok(p) = v.trim().parse::<u16>() {
                    self.state.settings.geoshield_bridge_port = p;
                    self.save_state();
                }
                Task::none()
            }
            Message::ToggleGeoShieldTz(v) => {
                self.state.settings.geoshield_sync_tz = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldLocale(v) => {
                self.state.settings.geoshield_sync_locale = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldLocation(v) => {
                self.state.settings.geoshield_spoof_location = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldWebRtc(v) => {
                self.state.settings.geoshield_webrtc = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldWebRtcStrict(v) => {
                self.state.settings.geoshield_webrtc_strict = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldDoh(v) => {
                self.state.settings.geoshield_doh = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldIpv6(v) => {
                self.state.settings.geoshield_block_ipv6 = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldKillSwitch(v) => {
                self.state.settings.geoshield_kill_switch = v;
                self.save_state();
                Task::none()
            }
            Message::ToggleGeoShieldBridge(v) => {
                self.state.settings.geoshield_bridge_enabled = v;
                self.save_state();
                Task::none()
            }
            Message::RestoreGeoShieldOsDefaults => {
                let rcore_custom = self.state.settings.rcore_path.clone();
                self.status_note = "Restoring GeoShield OS defaults...".into();
                Task::perform(
                    async move {
                        let Some(bin) = resolve_core_binary(CoreEngine::Rcore, &rcore_custom)
                        else {
                            return "rcore binary not found (download rcore in Core Manager)".into();
                        };
                        let mut cmd = tokio::process::Command::new(&bin);
                        cmd.args(["geoshield", "restore", "--no-color"]);
                        #[cfg(windows)]
                        {
                            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                            cmd.creation_flags(CREATE_NO_WINDOW);
                        }
                        match tokio::time::timeout(Duration::from_secs(15), cmd.output()).await {
                            Ok(Ok(out)) => {
                                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                                if !stdout.is_empty() {
                                    stdout
                                } else if !stderr.is_empty() {
                                    stderr
                                } else if out.status.success() {
                                    "GeoShield OS defaults restored.".into()
                                } else {
                                    format!("Restore exited with {}", out.status)
                                }
                            }
                            Ok(Err(e)) => format!("Restore failed: {e}"),
                            Err(_) => "Restore timed out".into(),
                        }
                    },
                    Message::GeoShieldRestoreFinished,
                )
            }
            Message::GeoShieldRestoreFinished(msg) => {
                self.status_note = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Info, format!("[geoshield] {msg}"));
                Task::none()
            }
            Message::ApplyGeoShieldAndRestart => {
                self.active_modal = None;
                self.save_state();
                if self.runtime.is_running() {
                    return self.start_selected();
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
                    self.status_note = "System Proxy disabled".into();
                } else {
                    self.status_note = "System Proxy enabled (will activate when core starts)".into();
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
                self.rebuild_log_editor();
                if self.runtime.is_running() {
                    return self.start_selected();
                }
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
            Message::WindowOpacityChanged(val) => {
                let clamped = val.clamp(0.45, 1.0);
                self.state.settings.window_opacity = clamped;
                self.save_state();
                if let Some(id) = self.main_window_id {
                    return window_fx::apply_window_opacity(id, clamped)
                        .map(Message::OpacityApplied);
                }
                Task::none()
            }
            Message::LogFilterChanged(f) => {
                self.log_filter = f;
                self.rebuild_log_editor();
                Task::none()
            }
            Message::LogEditorAction(action) => {
                if !matches!(
                    action,
                    text_editor::Action::Edit(_) | text_editor::Action::Scroll { .. }
                ) {
                    self.log_editor.perform(action);
                }
                Task::none()
            }
            Message::CopyLogs => {
                let text_to_copy = self
                    .log_editor
                    .selection()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.log_editor.text());
                if !text_to_copy.is_empty() {
                    self.status_note = "Copied logs to clipboard".into();
                    return clipboard::write(text_to_copy);
                }
                Task::none()
            }
            Message::ClearLogs => {
                self.runtime.clear_logs();
                self.log_snapshot.clear();
                self.last_parsed_log_text = None;
                self.rebuild_log_editor();
                Task::none()
            }
            Message::ConnFilterChanged(v) => {
                self.conn_filter = v;
                Task::none()
            }
            Message::FilterByApp(app) => {
                if self.conn_filter.eq_ignore_ascii_case(&app) {
                    self.conn_filter.clear();
                } else {
                    self.conn_filter = app;
                }
                Task::none()
            }
            Message::ClearConnections => {
                self.connections.clear();
                Task::none()
            }
            Message::CheckExitAndUnlocks => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(pid) = self.running_profile_id else {
                    self.status_note = "Connect to a profile first to check Exit IP & Unlocks".into();
                    return Task::none();
                };
                if !self.runtime.is_running() {
                    self.status_note = "Connect to a profile first to check Exit IP & Unlocks".into();
                    return Task::none();
                }
                let http_port = self.state.settings.http_port;
                self.checking_exit_ids.insert(pid);
                self.checking_unlock_ids.insert(pid);
                self.status_note = "Checking Exit IP & AI/Streaming unlocks...".into();
                Task::batch([
                    Task::perform(
                        async move {
                            fetch_exit_geoip(http_port)
                                .await
                                .map_err(|e| format!("{e:#}"))
                        },
                        move |res| Message::ExitGeoFinished(pid, res),
                    ),
                    Task::perform(
                        async move {
                            probe_service_unlocks(http_port)
                                .await
                                .map_err(|e| format!("{e:#}"))
                        },
                        move |res| Message::UnlocksFinished(pid, res),
                    ),
                ])
            }
            Message::ExitGeoFinished(pid, res) => {
                self.checking_exit_ids.remove(&pid);
                match res {
                    Ok(info) => {
                        if self.running_profile_id == Some(pid) {
                            self.active_exit_info = Some(info.clone());
                        }
                        if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == pid) {
                            p.exit_ip = Some(info.ip.clone());
                            p.exit_location = Some(info.location.clone());
                        }
                        self.runtime.push_log(
                            LogLevelTag::Info,
                            format!(
                                "[exit] {} ({}) — {}",
                                info.location,
                                info.ip,
                                if info.isp.is_empty() { "unknown ISP" } else { &info.isp }
                            ),
                        );
                        self.save_state();
                    }
                    Err(e) => {
                        self.runtime.push_log(
                            LogLevelTag::Warn,
                            format!("[exit] GeoIP lookup failed: {e}"),
                        );
                    }
                }
                Task::none()
            }
            Message::UnlocksFinished(pid, res) => {
                self.checking_unlock_ids.remove(&pid);
                match res {
                    Ok(tags) => {
                        if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == pid) {
                            p.unlocks = tags.clone();
                        }
                        let summary = if tags.is_empty() {
                            "none detected".to_string()
                        } else {
                            tags.join(", ")
                        };
                        self.status_note = format!("Unlocks: {summary}");
                        self.runtime.push_log(
                            LogLevelTag::Info,
                            format!("[unlocks] {summary}"),
                        );
                        self.save_state();
                    }
                    Err(e) => {
                        self.status_note = format!("Unlock check failed: {e}");
                        self.runtime.push_log(
                            LogLevelTag::Warn,
                            format!("[unlocks] check failed: {e}"),
                        );
                    }
                }
                Task::none()
            }
            Message::RunSpeedTest => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(pid) = self.running_profile_id else {
                    self.status_note = "Connect to a profile first to run Speed Test".into();
                    return Task::none();
                };
                if !self.runtime.is_running() {
                    self.status_note = "Connect to a profile first to run Speed Test".into();
                    return Task::none();
                }
                if self.testing_speed_ids.contains(&pid) {
                    return Task::none();
                }
                let http_port = self.state.settings.http_port;
                self.testing_speed_ids.insert(pid);
                self.status_note = "Running download speed test via proxy...".into();
                self.runtime.push_log(
                    LogLevelTag::Info,
                    "[speed] measuring download speed via active proxy...",
                );
                Task::perform(
                    async move {
                        run_speed_test(http_port)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::SpeedTestFinished(pid, res),
                )
            }
            Message::SpeedTestFinished(pid, res) => {
                self.testing_speed_ids.remove(&pid);
                match res {
                    Ok(mbps) => {
                        if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == pid) {
                            p.speed_mbps = Some(mbps);
                        }
                        self.status_note = format!("Speed Test: {mbps:.1} Mbps");
                        self.runtime.push_log(
                            LogLevelTag::Info,
                            format!("[speed] download speed: {mbps:.1} Mbps"),
                        );
                        self.save_state();
                    }
                    Err(e) => {
                        self.status_note = format!("Speed Test failed: {e}");
                        self.runtime.push_log(
                            LogLevelTag::Warn,
                            format!("[speed] failed: {e}"),
                        );
                    }
                }
                Task::none()
            }
            Message::DiagEditorAction(action) => {
                if !matches!(
                    action,
                    text_editor::Action::Edit(_) | text_editor::Action::Scroll { .. }
                ) {
                    self.diag_editor.perform(action);
                }
                Task::none()
            }
            Message::CopyDiag => {
                let text_to_copy = self
                    .diag_editor
                    .selection()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.diag_editor.text());
                if !text_to_copy.is_empty() {
                    self.status_note = "Copied diagnostics output to clipboard".into();
                    return clipboard::write(text_to_copy);
                }
                Task::none()
            }
            Message::ClearDiag => {
                self.set_diag_output(String::new());
                Task::none()
            }
            Message::GlobalShortcut(act) => match act {
                GlobalKeyAction::Escape => {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.group_menu = None;
                    if self.editing_sub_idx.is_some() {
                        self.editing_sub_idx = None;
                    } else if self.active_modal.is_some()
                        && self.active_modal != Some(Modal::FirstRunSetup)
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
                        return self.start_selected();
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

    fn view(&self, _id: window::Id) -> Element<'_, Message> {
        let bottom_portion = (self.bottom_panel_ratio * 1000.0).round().clamp(150.0, 780.0) as u16;
        let top_portion = 1000u16.saturating_sub(bottom_portion).max(150);

        let splitter = mouse_area(
            container(
                text("······")
                    .size(10)
                    .color(Color::from_rgb(0.45, 0.50, 0.56)),
            )
            .width(Length::Fill)
            .height(Length::Fixed(10.0))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
        )
        .interaction(mouse::Interaction::ResizingVertically)
        .on_press(Message::StartSplitterDrag);

        let opacity = self.state.settings.window_opacity;
        let base = container(
            column![
                self.view_toolbar(),
                self.view_group_bar(),
                self.view_selected_action_strip(),
                self.view_server_table(top_portion),
                splitter,
                self.view_bottom_panel(bottom_portion),
                self.view_status_bar(),
            ]
            .spacing(0),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |t| theme::app_surface(t, opacity));

        let mut layers = stack![base];

        // Top dropdown menu overlay (Program / Settings / Groups / Routing / Tools)
        if let Some(menu) = self.open_menu {
            layers = layers.push(self.view_top_menu_overlay(menu));
        }

        // Row context menu overlay (right-click or Actions ▾)
        if let Some((pid, pos)) = self.context_menu {
            layers = layers.push(self.view_context_menu_overlay(pid, pos));
        }

        // Group / Subscription tab menu overlay (Throne-style left-click active tab / right-click any tab / sub name)
        if let Some((ref grp, pos)) = self.group_menu {
            layers = layers.push(self.view_group_menu_overlay(grp, pos));
        }

        // Modal dialog overlay (First-run Core Setup, Core Manager, Settings, Groups, New Profile)
        if let Some(modal) = self.active_modal {
            layers = layers.push(self.view_modal_overlay(modal));
        }

        layers.into()
    }

    /// Throne 1.4.7 top toolbar with colored minimalist vector icons:
    /// [Program ▾] [Settings ▾] [Groups ▾] [Routing ▾] [Tools ▾]  (▶)  [☐ Tun Mode / ☐ System Proxy [HTTP ▾]]   [Core pill]
    fn view_toolbar(&self) -> Element<'_, Message> {
        let is_light = self.state.settings.theme == AppTheme::Light;
        let opacity = self.state.settings.window_opacity;
        let tool_btn = |glyph: ToolbarGlyph, label: &'static str, menu: TopMenu| {
            let is_open = self.open_menu == Some(menu);
            button(
                container(
                    column![
                        toolbar_icon(glyph, is_light),
                        text(format!("{label} ▾")).size(11),
                    ]
                    .spacing(2)
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill),
            )
            .width(Length::Fixed(76.0))
            .height(Length::Fixed(48.0))
            .padding([4, 4])
            .style(move |t, s| theme::toolbar_button(t, s, is_open))
            .on_press(Message::ToggleTopMenu(menu))
        };

        let running = self.runtime.is_running();
        let power_btn = button(
            container(
                column![
                    toolbar_icon(
                        if running {
                            ToolbarGlyph::Stop
                        } else {
                            ToolbarGlyph::Start
                        },
                        is_light
                    ),
                    text(if running { "Stop" } else { "Start" }).size(11),
                ]
                .spacing(2)
                .width(Length::Fill)
                .align_x(Alignment::Center),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill),
        )
        .width(Length::Fixed(76.0))
        .height(Length::Fixed(48.0))
        .padding([4, 4])
        .style(move |t, s| theme::power_button(t, s, running))
        .on_press(Message::ToggleConnect);

        let sys_toggles = column![
            row![
                checkbox(self.state.settings.system_tun)
                    .label("Tun Mode")
                    .on_toggle(Message::ToggleTun)
                    .size(15)
                    .text_size(12),
                checkbox(self.state.settings.geoshield_enabled)
                    .label("GeoShield")
                    .on_toggle(Message::ToggleGeoShield)
                    .size(15)
                    .text_size(12),
                button(text("⚙").size(11))
                    .padding([1, 6])
                    .style(|t, s| theme::range_button(t, s, false))
                    .on_press(Message::OpenModal(Modal::GeoShieldSettings)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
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
                tool_btn(ToolbarGlyph::Program, "Program", TopMenu::Program),
                tool_btn(ToolbarGlyph::Settings, "Settings", TopMenu::Settings),
                tool_btn(ToolbarGlyph::Groups, "Groups", TopMenu::Groups),
                tool_btn(ToolbarGlyph::Routing, "Routing", TopMenu::Routing),
                tool_btn(ToolbarGlyph::Tools, "Tools", TopMenu::Tools),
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
        .style(move |t| theme::toolbar_surface(t, opacity))
        .into()
    }

    /// Throne Group Tabs Strip (`[ Default ] [ Sub1 ] [ + ] ... [ search ] [ filter ]`).
    fn view_group_bar(&self) -> Element<'_, Message> {
        let is_light = self.state.settings.theme == AppTheme::Light;
        let mut tabs = row![].spacing(2).align_y(Alignment::Center);
        for g in self.groups_list() {
            let active = self.selected_group == g;
            let label = if active { format!("{g} ▾") } else { g.clone() };
            let g_left = g.clone();
            let g_right = g;
            let tab_btn = button(text(label).size(12))
                .padding([5, 13])
                .style(move |t, s| theme::tab_button(t, s, active))
                .on_press(Message::GroupTabLeftClick(g_left));
            tabs = tabs.push(
                mouse_area(tab_btn).on_right_press(Message::GroupTabRightClick(g_right)),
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
            button(filter_icon(is_light))
                .padding([5, 8])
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
                pill("Unlocks", Message::CheckExitAndUnlocks, false),
                pill("Speed", Message::RunSpeedTest, false),
                pill("All", Message::RunDiagnostic(pid, DiagnosticKind::All), false),
                pill("Info", Message::RunDiagnostic(pid, DiagnosticKind::Info), false),
                pill("QR", Message::ShowProfileQr(pid), false),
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

    /// Throne 1.4.7 Server Table (`# | Type | Address | Name | Latency | Exit IP | Speed | Traffic`).
    /// Supports left-click select, double left-click connect, and right-click context menu!
    fn view_server_table(&self, height_portion: u16) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;
        let header = container(
            row![
                text("#").width(Length::Fixed(30.0)).size(11),
                text("Type").width(Length::Fixed(64.0)).size(11),
                text("Address").width(Length::FillPortion(2)).size(11),
                text("Name").width(Length::FillPortion(3)).size(11),
                text("Latency").width(Length::Fixed(92.0)).size(11),
                text("Exit IP").width(Length::Fixed(196.0)).size(11),
                text("Speed").width(Length::Fixed(78.0)).size(11),
                text("Traffic").width(Length::Fixed(118.0)).size(11),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([5, 10])
        .width(Length::Fill)
        .style(move |t| theme::table_header(t, opacity));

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
                let is_checking_exit = self.checking_exit_ids.contains(&p.id)
                    || self.checking_unlock_ids.contains(&p.id);
                let is_testing_speed = self.testing_speed_ids.contains(&p.id);

                let test_text = if is_testing {
                    "Testing...".to_string()
                } else if let Some(ref res) = p.test_result {
                    res.clone()
                } else if let Some(ms) = p.latency_ms {
                    format!("{ms} ms")
                } else {
                    String::new()
                };
                let is_bad = test_text.contains("Fail")
                    || test_text.contains("Timeout")
                    || test_text.contains("Error")
                    || test_text.contains("100.0%")
                    || test_text.contains("100%");
                let test_color = if is_testing {
                    Color::from_rgb(0.45, 0.75, 0.98)
                } else if is_bad {
                    Color::from_rgb(0.95, 0.44, 0.44)
                } else if let Some(ms) = p.latency_ms {
                    if ms < 250 {
                        Color::from_rgb(0.28, 0.84, 0.52)
                    } else if ms < 800 {
                        Color::from_rgb(0.96, 0.76, 0.25)
                    } else {
                        Color::from_rgb(0.95, 0.58, 0.25)
                    }
                } else if test_text.contains("0.0%") {
                    Color::from_rgb(0.28, 0.84, 0.52)
                } else {
                    Color::from_rgb(0.68, 0.73, 0.80)
                };

                let exit_cell: Element<'_, Message> = if is_checking_exit {
                    text("Checking...")
                        .size(11)
                        .color(Color::from_rgb(0.45, 0.75, 0.98))
                        .width(Length::Fixed(196.0))
                        .into()
                } else if !p.unlocks.is_empty() {
                    let mut badges = row![].spacing(3).align_y(Alignment::Center);
                    let max_show = 5usize;
                    for tag in p.unlocks.iter().take(max_show) {
                        let col = unlock_badge_color(tag);
                        badges = badges.push(
                            container(text(tag.as_str()).size(9.5).color(col))
                                .padding([1, 4])
                                .style(move |_| theme::unlock_badge(col)),
                        );
                    }
                    if p.unlocks.len() > max_show {
                        badges = badges.push(
                            text(format!("+{}", p.unlocks.len() - max_show))
                                .size(9.5)
                                .color(Color::from_rgb(0.68, 0.73, 0.80)),
                        );
                    }
                    container(badges)
                        .width(Length::Fixed(196.0))
                        .clip(true)
                        .into()
                } else if let Some(ref loc) = p.exit_location {
                    text(truncate_middle(loc, 26))
                        .size(11)
                        .color(Color::from_rgb(0.76, 0.82, 0.88))
                        .width(Length::Fixed(196.0))
                        .into()
                } else if let Some(ref ip) = p.exit_ip {
                    text(ip.as_str())
                        .size(11)
                        .color(Color::from_rgb(0.76, 0.82, 0.88))
                        .width(Length::Fixed(196.0))
                        .into()
                } else {
                    text("")
                        .width(Length::Fixed(196.0))
                        .size(11)
                        .into()
                };

                let (speed_str, speed_col) = if is_testing_speed {
                    ("Testing...".to_string(), Color::from_rgb(0.45, 0.75, 0.98))
                } else if let Some(mbps) = p.speed_mbps {
                    let col = if mbps >= 20.0 {
                        Color::from_rgb(0.28, 0.84, 0.52)
                    } else if mbps >= 5.0 {
                        Color::from_rgb(0.96, 0.76, 0.25)
                    } else {
                        Color::from_rgb(0.95, 0.50, 0.35)
                    };
                    (format!("{mbps:.1} Mbps"), col)
                } else {
                    (String::new(), Color::from_rgb(0.68, 0.73, 0.80))
                };

                let traffic_str = if p.tx_bytes > 0 || p.rx_bytes > 0 {
                    format!(
                        "{}↑ {}↓",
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
                            .width(Length::Fixed(30.0))
                            .size(12)
                            .color(if running_this {
                                Color::from_rgb(0.28, 0.86, 0.50)
                            } else {
                                Color::from_rgb(0.68, 0.72, 0.78)
                            }),
                        text(&p.protocol).width(Length::Fixed(64.0)).size(11.5),
                        text(format!("{}:{}", p.address, p.port))
                            .width(Length::FillPortion(2))
                            .size(11.5),
                        text(&p.name).width(Length::FillPortion(3)).size(12),
                        text(test_text)
                            .width(Length::Fixed(92.0))
                            .size(11.5)
                            .color(test_color),
                        exit_cell,
                        text(speed_str)
                            .width(Length::Fixed(78.0))
                            .size(11)
                            .color(speed_col),
                        text(traffic_str)
                            .width(Length::Fixed(118.0))
                            .size(10.5)
                            .color(Color::from_rgb(0.75, 0.79, 0.84)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .width(Length::Fill)
                .style(move |t| theme::table_row(t, idx, selected, running_this, opacity));

                let pid = p.id;
                let clickable_row = mouse_area(row_inner)
                    .on_press(Message::RowLeftClick(pid))
                    .on_double_click(Message::RowDoubleClick(pid))
                    .on_right_press(Message::RowRightClick(pid));

                rows = rows.push(clickable_row);
            }
        }

        let mut table_col = column![].spacing(0);
        if let Some((sub_idx, sub)) = self
            .state
            .subscriptions
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == self.selected_group)
        {
            if let Some(ref info) = sub.info {
                if info.has_display_info() {
                    table_col = table_col.push(self.view_sub_info_bar(sub_idx, sub, info));
                }
            }
        }
        table_col = table_col.push(header);
        table_col = table_col.push(scrollable(rows).height(Length::Fill));

        container(
            container(table_col)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(move |t| theme::table_surface(t, opacity)),
        )
        .padding([0, 10])
        .width(Length::Fill)
        .height(Length::FillPortion(height_portion))
        .into()
    }

    /// Throne-style subscription traffic/expiry banner shown above the table header
    /// whenever the active group's subscription response returned `subscription-userinfo` /
    /// `profile-title` / `profile-web-page-url` / `support-url` headers.
    fn view_sub_info_bar<'a>(
        &'a self,
        sub_idx: usize,
        sub: &'a SubscriptionItem,
        info: &'a SubscriptionInfo,
    ) -> Element<'a, Message> {
        let title = info
            .profile_title
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&sub.name);

        let sub_name_btn = button(text(format!("{title} ▾")).size(12.5))
            .padding([2, 6])
            .style(|t, s| theme::menu_item(t, s, false))
            .on_press(Message::OpenGroupMenu(sub.name.clone()));

        let mut bar = row![sub_name_btn]
            .spacing(10)
            .align_y(Alignment::Center);

        let used = info.used_bytes();
        if let Some(total) = info.total {
            if total > 0 {
                let ratio = (used as f64 / total as f64).clamp(0.0, 1.0);
                let pct = ((used as f64 / total as f64) * 100.0).round() as u64;
                let bar_color = if pct >= 90 {
                    Color::from_rgb(0.88, 0.34, 0.34)
                } else if pct >= 75 {
                    Color::from_rgb(0.92, 0.68, 0.20)
                } else {
                    Color::from_rgb(0.24, 0.72, 0.34)
                };
                let bar_width = 132.0f32;
                let inner_width = bar_width - 4.0;
                let fill_width = (inner_width * ratio as f32)
                    .round()
                    .clamp(if used > 0 { 2.0 } else { 0.0 }, inner_width);
                let fill = container(space::horizontal().width(Length::Fixed(fill_width)))
                    .height(Length::Fixed(8.0))
                    .style(move |_theme| theme::progress_fill(bar_color));
                let track = container(fill)
                    .width(Length::Fixed(bar_width))
                    .height(Length::Fixed(10.0))
                    .padding(1)
                    .style(theme::progress_track);

                bar = bar.push(track);
                bar = bar.push(
                    text(format!(
                        "{} / {} ({pct}%)",
                        format_total_bytes(used),
                        format_total_bytes(total)
                    ))
                    .size(11.5)
                    .color(Color::from_rgb(0.76, 0.80, 0.85)),
                );
            } else {
                bar = bar.push(
                    text(format!("{} / ∞", format_total_bytes(used)))
                        .size(11.5)
                        .color(Color::from_rgb(0.76, 0.80, 0.85)),
                );
            }
        } else if info.upload.is_some() || info.download.is_some() {
            bar = bar.push(
                text(format!("Used: {}", format_total_bytes(used)))
                    .size(11.5)
                    .color(Color::from_rgb(0.76, 0.80, 0.85)),
            );
        }

        if let Some(exp) = info.expire {
            let (exp_label, exp_color) = format_sub_expiry(exp);
            bar = bar.push(
                text("•")
                    .size(11)
                    .color(Color::from_rgb(0.48, 0.52, 0.58)),
            );
            bar = bar.push(text(exp_label).size(11.5).color(exp_color));
        }

        bar = bar.push(space::horizontal());

        let has_links = info.web_page_url.is_some() || info.support_url.is_some();
        if has_links {
            bar = bar.push(
                text("|")
                    .size(12)
                    .color(Color::from_rgb(0.36, 0.40, 0.46)),
            );
        }
        if let Some(ref portal) = info.web_page_url {
            let url = portal.clone();
            bar = bar.push(
                button(text("↗ Portal").size(11.5))
                    .padding([2, 7])
                    .style(|t, s| theme::menu_item(t, s, false))
                    .on_press(Message::OpenExternalUrl(url)),
            );
        }
        if let Some(ref support) = info.support_url {
            let url = support.clone();
            bar = bar.push(
                button(text("✉ Support").size(11.5))
                    .padding([2, 7])
                    .style(|t, s| theme::menu_item(t, s, false))
                    .on_press(Message::OpenExternalUrl(url)),
            );
        }

        let updating = self.updating_subs.contains(&sub_idx);
        bar = bar.push(
            button(text(if updating { "..." } else { "↻" }).size(11.5))
                .padding([2, 7])
                .style(|t, s| theme::menu_item(t, s, false))
                .on_press(Message::UpdateSubscription(sub_idx)),
        );

        let opacity = self.state.settings.window_opacity;
        container(bar)
            .padding([5, 12])
            .width(Length::Fill)
            .style(move |t| theme::sub_info_bar(t, opacity))
            .into()
    }

    /// Throne 1.4.7 Bottom Tabbed Panel: `[ Logs ] [ Connections ] [ Diagnostics ] [ Traffic Graph ] [ Runtime Stats ]`.
    fn view_bottom_panel(&self, height_portion: u16) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;
        let btab = |label: &'static str, tab: BottomTab| {
            let active = self.bottom_tab == tab;
            button(text(label).size(12))
                .padding([5, 12])
                .style(move |t, s| theme::tab_button(t, s, active))
                .on_press(Message::SwitchBottomTab(tab))
        };

        let tab_bar = row![
            btab("Logs", BottomTab::Logs),
            btab("Connections", BottomTab::Connections),
            btab("Diagnostics", BottomTab::Diagnostics),
            btab("Traffic Graph", BottomTab::TrafficGraph),
            btab("Runtime Stats", BottomTab::RuntimeStats),
            space::horizontal(),
        ]
        .spacing(2)
        .align_y(Alignment::Center);

        let body: Element<'_, Message> = match self.bottom_tab {
            BottomTab::TrafficGraph => self.view_traffic_graph_tab(),
            BottomTab::Logs => self.view_logs_tab(),
            BottomTab::Connections => self.view_connections_tab(),
            BottomTab::Diagnostics => self.view_diagnostics_tab(),
            BottomTab::RuntimeStats => self.view_runtime_stats_tab(),
        };

        container(
            column![
                tab_bar,
                container(body)
                    .padding(8)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |t| theme::panel(t, opacity)),
            ]
            .spacing(0),
        )
        .padding(Padding {
            top: 0.0,
            right: 10.0,
            bottom: 6.0,
            left: 10.0,
        })
        .width(Length::Fill)
        .height(Length::FillPortion(height_portion))
        .into()
    }

    /// Pixel-faithful Throne Traffic Graph tab:
    /// Left 78%: Canvas (Y ticks, X timestamps, hatched `Stopped` overlay, Down/Up lines)
    /// Right 22%: `[ 1m ] [ 2m ] [ 5m ] [ 10m ]`, `— ↓ Down  -- ↑ Up`, `● Proxy`, `● Session`
    fn view_traffic_graph_tab(&self) -> Element<'_, Message> {
        let is_light = self.state.settings.theme == AppTheme::Light;
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();

        let chart = container(
            canvas(SpeedGraph {
                history: &self.traffic.history,
                window: self.graph_window,
                is_light,
                opacity,
            })
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::FillPortion(8))
        .height(Length::Fill)
        .style(move |t| theme::terminal_box(t, opacity));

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
            space::horizontal().width(Length::Fixed(8.0)),
            text("Level:")
                .size(11)
                .color(Color::from_rgb(0.62, 0.68, 0.75)),
            pick_list(
                &LOG_LEVELS[..],
                LOG_LEVELS
                    .iter()
                    .copied()
                    .find(|l| *l == self.state.settings.log_level),
                |s: &str| Message::LogLevelSelected(s.to_string()),
            )
            .text_size(11)
            .padding([2, 6]),
            space::horizontal(),
            text("Drag to select • Ctrl+C to copy")
                .size(10.5)
                .color(Color::from_rgb(0.55, 0.60, 0.66)),
            button(text("Copy").size(11))
                .padding([2, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyLogs),
            button(text("Clear").size(11))
                .padding([2, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearLogs),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let opacity = self.state.settings.window_opacity;
        let editor = text_editor(&self.log_editor)
            .on_action(Message::LogEditorAction)
            .font(Font::MONOSPACE)
            .size(11.5)
            .padding(6)
            .height(Length::Shrink);

        column![
            toolbar,
            container(
                scrollable(editor)
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .clip(true)
            .style(move |t| theme::terminal_box(t, opacity)),
        ]
        .spacing(6)
        .into()
    }

    /// Throne 1.4.7 Connections Tab: live parsed destinations, protocols, outbounds, and hit counts.
    fn view_connections_tab(&self) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;
        let q = self.conn_filter.trim().to_ascii_lowercase();
        let filtered: Vec<&ConnectionEntry> = self
            .connections
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.destination.to_ascii_lowercase().contains(&q)
                    || c.outbound.to_ascii_lowercase().contains(&q)
                    || c.protocol.to_ascii_lowercase().contains(&q)
                    || c.app.to_ascii_lowercase().contains(&q)
            })
            .collect();

        let toolbar = row![
            text_input("Filter app / destination / outbound / protocol...", &self.conn_filter)
                .on_input(Message::ConnFilterChanged)
                .width(Length::Fixed(300.0))
                .size(11.5)
                .padding([3, 8]),
            text(format!("{} tracked", filtered.len()))
                .size(11)
                .color(Color::from_rgb(0.62, 0.68, 0.75)),
            space::horizontal(),
            button(text("Clear").size(11))
                .padding([2, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearConnections),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut apps_strip = row![
            text("Apps using VPN:")
                .size(11)
                .color(Color::from_rgb(0.62, 0.68, 0.75)),
        ]
        .spacing(5)
        .align_y(Alignment::Center);

        if self.active_vpn_apps.is_empty() {
            apps_strip = apps_strip.push(
                text(if self.runtime.is_running() {
                    "No active app sockets right now (browse or open an app to detect)"
                } else {
                    "Stopped"
                })
                .size(11)
                .color(Color::from_rgb(0.55, 0.60, 0.66)),
            );
        } else {
            for usage in self.active_vpn_apps.iter().take(10) {
                let active_filter = self.conn_filter.eq_ignore_ascii_case(&usage.app_name);
                let app_for_msg = usage.app_name.clone();
                apps_strip = apps_strip.push(
                    button(text(format!("{} ({})", usage.app_name, usage.connections)).size(10.5))
                        .padding([2, 7])
                        .style(move |t, s| theme::range_button(t, s, active_filter))
                        .on_press(Message::FilterByApp(app_for_msg)),
                );
            }
        }

        let header = container(
            row![
                text("Time").width(Length::Fixed(68.0)).size(11),
                text("App").width(Length::Fixed(116.0)).size(11),
                text("Proto").width(Length::Fixed(72.0)).size(11),
                text("Destination").width(Length::Fill).size(11),
                text("Outbound").width(Length::Fixed(96.0)).size(11),
                text("Hits").width(Length::Fixed(46.0)).size(11),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([4, 8])
        .width(Length::Fill)
        .style(move |t| theme::table_header(t, opacity));

        let mut list = column![].spacing(0);
        if filtered.is_empty() {
            list = list.push(
                container(
                    text("No connections captured yet. Connect a profile and browse to see live routes ([proxy] / [direct] / [block]).")
                        .size(11.5)
                        .color(Color::from_rgb(0.58, 0.63, 0.70)),
                )
                .padding(14),
            );
        } else {
            for (idx, c) in filtered.iter().enumerate() {
                let ob_col = if c.failed {
                    Color::from_rgb(0.95, 0.44, 0.44)
                } else if c.outbound.eq_ignore_ascii_case("direct") {
                    Color::from_rgb(0.28, 0.84, 0.52)
                } else if c.outbound.eq_ignore_ascii_case("block")
                    || c.outbound.eq_ignore_ascii_case("reject")
                {
                    Color::from_rgb(0.95, 0.48, 0.44)
                } else {
                    Color::from_rgb(0.38, 0.72, 0.98)
                };
                let ob_label = if c.failed {
                    format!("{} (err)", c.outbound)
                } else {
                    c.outbound.clone()
                };
                let app_text = if c.app.is_empty() { "—" } else { c.app.as_str() };
                let app_col = if c.app.is_empty() {
                    Color::from_rgb(0.48, 0.53, 0.60)
                } else {
                    Color::from_rgb(0.46, 0.84, 0.76)
                };
                list = list.push(
                    container(
                        row![
                            text(c.last_seen.as_str())
                                .width(Length::Fixed(68.0))
                                .size(11)
                                .color(Color::from_rgb(0.60, 0.66, 0.73)),
                            text(app_text)
                                .width(Length::Fixed(116.0))
                                .size(11)
                                .color(app_col),
                            text(c.protocol.as_str())
                                .width(Length::Fixed(72.0))
                                .size(11)
                                .color(Color::from_rgb(0.75, 0.80, 0.86)),
                            text(c.destination.as_str())
                                .width(Length::Fill)
                                .size(11.5),
                            text(ob_label)
                                .width(Length::Fixed(96.0))
                                .size(11)
                                .color(ob_col),
                            text(c.hits.to_string())
                                .width(Length::Fixed(46.0))
                                .size(11)
                                .color(Color::from_rgb(0.66, 0.72, 0.78)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding([4, 8])
                    .width(Length::Fill)
                    .style(move |t| theme::table_row(t, idx, false, false, opacity)),
                );
            }
        }

        column![
            toolbar,
            apps_strip,
            container(column![header, scrollable(list).height(Length::Fill)].spacing(0))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(move |t| theme::terminal_box(t, opacity)),
        ]
        .spacing(5)
        .into()
    }

    /// Throne 1.4.7 Runtime Stats Tab: live engine, Exit GeoIP, Unlocks, Speed, RSS memory, and traffic totals.
    fn view_runtime_stats_tab(&self) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();
        let active_prof = self
            .running_profile_id
            .and_then(|rid| self.state.profiles.iter().find(|p| p.id == rid))
            .or_else(|| self.selected_profile());

        let uptime_str = if running {
            let s = self.runtime.uptime_secs();
            format!("Running ({:02}:{:02}:{:02})", s / 3600, (s % 3600) / 60, s % 60)
        } else {
            "Stopped".into()
        };

        let gui_rss = read_process_rss_mb(None)
            .map(|mb| format!("{mb:.1} MiB"))
            .unwrap_or_else(|| "N/A".into());
        let core_rss = self
            .runtime
            .core_pid()
            .and_then(|pid| read_process_rss_mb(Some(pid)))
            .map(|mb| format!("{mb:.1} MiB"))
            .unwrap_or_else(|| if running { "Active".into() } else { "—".into() });

        let kv = |k: &'static str, v: String, val_col: Option<Color>| {
            row![
                text(k)
                    .width(Length::Fixed(128.0))
                    .size(11.5)
                    .color(Color::from_rgb(0.62, 0.68, 0.75)),
                text(v).size(11.5).color(val_col.unwrap_or(Color::from_rgb(0.88, 0.91, 0.95))),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
        };

        let left_card = container(
            column![
                text("Core & Inbound Runtime").size(12.5),
                rule::horizontal(1),
                kv("Core Engine:", self.state.settings.core.short_label().into(), None),
                kv(
                    "Status:",
                    uptime_str,
                    Some(if running {
                        Color::from_rgb(0.28, 0.86, 0.50)
                    } else {
                        Color::from_rgb(0.75, 0.79, 0.84)
                    }),
                ),
                kv(
                    "Active Profile:",
                    active_prof
                        .map(|p| format!("[{}] {}", p.group, p.name))
                        .unwrap_or_else(|| "None".into()),
                    None,
                ),
                kv("Routing Mode:", self.state.settings.routing_mode.to_string(), None),
                kv(
                    "Tunnel / Proxy:",
                    format!(
                        "TUN: {}  •  SysProxy: {} ({})",
                        if self.state.settings.system_tun { "ON" } else { "OFF" },
                        if self.state.settings.system_proxy { "ON" } else { "OFF" },
                        self.state.settings.system_proxy_mode
                    ),
                    None,
                ),
                kv(
                    "Inbound Ports:",
                    format!(
                        "SOCKS5 {}:{}  •  HTTP/Mixed {}:{}",
                        self.state.settings.listen_host(),
                        self.state.settings.socks_port,
                        self.state.settings.listen_host(),
                        self.state.settings.http_port
                    ),
                    None,
                ),
                kv("Memory (RSS):", format!("GUI: {gui_rss}  •  Core: {core_rss}"), None),
            ]
            .spacing(5),
        )
        .padding(10)
        .width(Length::FillPortion(1))
        .style(move |t| theme::terminal_box(t, opacity));

        let exit_ip = self
            .active_exit_info
            .as_ref()
            .map(|e| e.ip.clone())
            .or_else(|| active_prof.and_then(|p| p.exit_ip.clone()))
            .unwrap_or_else(|| "—".into());
        let exit_loc = self
            .active_exit_info
            .as_ref()
            .map(|e| e.location.clone())
            .or_else(|| active_prof.and_then(|p| p.exit_location.clone()))
            .unwrap_or_else(|| "—".into());
        let exit_isp = self
            .active_exit_info
            .as_ref()
            .map(|e| e.isp.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "—".into());
        let speed_str = active_prof
            .and_then(|p| p.speed_mbps)
            .map(|m| format!("{m:.1} Mbps"))
            .unwrap_or_else(|| "—".into());

        let mut unlock_row = row![
            text("Service Unlocks:")
                .width(Length::Fixed(128.0))
                .size(11.5)
                .color(Color::from_rgb(0.62, 0.68, 0.75)),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let unlocks = active_prof.map(|p| p.unlocks.as_slice()).unwrap_or(&[]);
        if unlocks.is_empty() {
            unlock_row = unlock_row.push(
                text("Not checked")
                    .size(11)
                    .color(Color::from_rgb(0.58, 0.64, 0.70)),
            );
        } else {
            for tag in unlocks {
                let col = unlock_badge_color(tag);
                unlock_row = unlock_row.push(
                    container(text(tag.as_str()).size(10).color(col))
                        .padding([1, 5])
                        .style(move |_| theme::unlock_badge(col)),
                );
            }
        }

        let right_card = container(
            column![
                row![
                    text("Exit IP, Unlocks & Throughput").size(12.5),
                    space::horizontal(),
                    button(text("Check Exit & Unlocks").size(11))
                        .padding([3, 8])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::CheckExitAndUnlocks),
                    button(text("Speed Test").size(11))
                        .padding([3, 8])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::RunSpeedTest),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                rule::horizontal(1),
                kv("Exit IP / Geo:", format!("{exit_ip}  ({exit_loc})"), None),
                kv("Exit ISP:", exit_isp, None),
                unlock_row,
                kv("Speed Test:", speed_str, Some(Color::from_rgb(0.28, 0.84, 0.52))),
                kv(
                    "Live / Peak Speed:",
                    format!(
                        "↓ {} (peak {})  •  ↑ {} (peak {})",
                        format_speed(self.traffic.current_down_bps),
                        format_speed(self.peak_down_bps),
                        format_speed(self.traffic.current_up_bps),
                        format_speed(self.peak_up_bps)
                    ),
                    None,
                ),
                kv(
                    "Session Traffic:",
                    format!(
                        "↓ {}  •  ↑ {}  •  Connections: {}",
                        format_total_bytes(self.traffic.total_down),
                        format_total_bytes(self.traffic.total_up),
                        self.connections.len()
                    ),
                    None,
                ),
                kv(
                    "Apps Using VPN:",
                    if self.active_vpn_apps.is_empty() {
                        "—".into()
                    } else {
                        self.active_vpn_apps
                            .iter()
                            .take(6)
                            .map(|a| format!("{} ({})", a.app_name, a.connections))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    Some(Color::from_rgb(0.46, 0.84, 0.76)),
                ),
            ]
            .spacing(5),
        )
        .padding(10)
        .width(Length::FillPortion(1))
        .style(move |t| theme::terminal_box(t, opacity));

        scrollable(
            row![left_card, right_card]
                .spacing(8)
                .width(Length::Fill),
        )
        .height(Length::Fill)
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
            text_input("wss://echo.websocket.org/", &self.state.settings.ws_url)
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
            text(if self.diag_busy { "Running..." } else { "" })
                .size(10.5)
                .color(Color::from_rgb(0.45, 0.78, 0.98)),
            button(text("Copy").size(11))
                .padding([3, 7])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyDiag),
            button(text("Clear").size(11))
                .padding([3, 7])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearDiag),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let opacity = self.state.settings.window_opacity;
        let output_box = container(
            scrollable(
                text_editor(&self.diag_editor)
                    .on_action(Message::DiagEditorAction)
                    .font(Font::MONOSPACE)
                    .size(11.5)
                    .padding(8)
                    .height(Length::Shrink),
            )
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .clip(true)
        .style(move |t| theme::terminal_box(t, opacity));

        column![controls, output_box].spacing(6).into()
    }

    /// Throne 1.4.7 bottom status strip:
    /// Left: `[Group] Profile (uptime)` + Exit IP Country/City  |  Center: `SOCKS / HTTP`  |  Right: `Proxy: ↓ ... ↑ ...`
    fn view_status_bar(&self) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();
        let active_prof = self
            .running_profile_id
            .and_then(|rid| self.state.profiles.iter().find(|p| p.id == rid))
            .or_else(|| self.selected_profile());

        let left_line1 = if running {
            let s = self.runtime.uptime_secs();
            let label = active_prof
                .map(|p| format!("[{}] {}", p.group, p.name))
                .unwrap_or_else(|| "Active".into());
            format!(
                "Running: {label}  ({:02}:{:02}:{:02})",
                s / 3600,
                (s % 3600) / 60,
                s % 60
            )
        } else {
            self.status_note.clone()
        };

        let exit_subline = if running {
            self.active_exit_info
                .as_ref()
                .map(|e| e.location.clone())
                .or_else(|| active_prof.and_then(|p| p.exit_location.clone()))
        } else {
            None
        };

        let mut left_col = column![text(left_line1).size(11.5).color(if running {
            Color::from_rgb(0.28, 0.86, 0.50)
        } else {
            Color::from_rgb(0.75, 0.79, 0.84)
        })]
        .spacing(1);
        if let Some(loc) = exit_subline {
            left_col = left_col.push(
                text(loc)
                    .size(10.5)
                    .color(Color::from_rgb(0.68, 0.76, 0.84)),
            );
        }

        let mid_str = if self.state.settings.socks_port == self.state.settings.http_port {
            format!(
                "Mixed: {}:{}",
                self.state.settings.listen_host(),
                self.state.settings.socks_port,
            )
        } else {
            format!(
                "SOCKS: {}:{}  |  HTTP/Mixed: {}:{}",
                self.state.settings.listen_host(),
                self.state.settings.socks_port,
                self.state.settings.listen_host(),
                self.state.settings.http_port,
            )
        };
        let mut mid_tags = Vec::new();
        if running && self.state.settings.system_proxy {
            mid_tags.push("SysProxy");
        }
        if running
            && self.state.settings.geoshield_enabled
            && self.state.settings.core == CoreEngine::Rcore
        {
            mid_tags.push("GeoShield");
        }
        let mid_str = if mid_tags.is_empty() {
            mid_str
        } else {
            format!("{mid_str}  [{}]", mid_tags.join(" • "))
        };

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
                left_col,
                space::horizontal(),
                text(mid_str).size(11.5).color(Color::from_rgb(0.78, 0.82, 0.86)),
                space::horizontal(),
                text(right_str).size(11.5).color(Color::from_rgb(0.75, 0.79, 0.84)),
            ]
            .align_y(Alignment::Center),
        )
        .padding([4, 12])
        .width(Length::Fill)
        .style(move |t| theme::status_bar(t, opacity))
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
                Self::menu_row_btn("Scan QR from Screen", "", Message::ScanScreenQr, false),
                Self::menu_row_btn("Import QR from Image...", "", Message::ImportQrImage, false),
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
                Self::menu_row_btn("Hide to Tray", "", Message::HideToTray, false),
                Self::menu_row_btn("Exit", "", Message::ExitApp, true),
            ]
            .spacing(2)
            .into(),

            TopMenu::Settings => column![
                Self::menu_row_btn("Basic Settings", "", Message::OpenModal(Modal::BasicSettings), false),
                Self::menu_row_btn("Core Manager (rcore / sing-box / xray)", "", Message::OpenModal(Modal::CoreManager), false),
                Self::menu_row_btn("Routing Settings", "", Message::OpenModal(Modal::RoutingSettings), false),
                Self::menu_row_btn("TUN & System Proxy Settings", "", Message::OpenModal(Modal::TunSettings), false),
                Self::menu_row_btn("GeoShield Privacy Shield", "", Message::OpenModal(Modal::GeoShieldSettings), false),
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
                Self::menu_row_btn("Check Exit IP & Unlocks (Active)", "", Message::CheckExitAndUnlocks, false),
                Self::menu_row_btn("GeoShield Leak Audit (Current)", "", Message::RunDiagnosticCurrent(DiagnosticKind::GeoShieldCheck), false),
                Self::menu_row_btn("Speed Test (Active Proxy)", "", Message::RunSpeedTest, false),
                rule::horizontal(1),
                Self::menu_row_btn("Show / Export QR Code", "", Message::ShowSelectedQr, false),
                Self::menu_row_btn("Scan QR from Screen", "", Message::ScanScreenQr, false),
                Self::menu_row_btn("Import QR from Image...", "", Message::ImportQrImage, false),
                rule::horizontal(1),
                Self::menu_row_btn("Connections", "", Message::SwitchBottomTab(BottomTab::Connections), false),
                Self::menu_row_btn("Traffic Graph", "", Message::SwitchBottomTab(BottomTab::TrafficGraph), false),
                Self::menu_row_btn("Runtime Stats", "", Message::SwitchBottomTab(BottomTab::RuntimeStats), false),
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
        let menu_h = 480.0f32;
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
            Self::menu_row_btn("Check Exit IP & Unlocks", "", Message::CheckExitAndUnlocks, false),
            Self::menu_row_btn("Run Speed Test", "", Message::RunSpeedTest, false),
            rule::horizontal(1),
            Self::menu_row_btn("Show / Export QR Code", "", Message::ShowProfileQr(pid), false),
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

    /// Floating Throne-style Group / Subscription menu triggered by left-clicking an active
    /// group/sub tab, left-clicking the subscription name banner, or right-clicking any group tab.
    fn view_group_menu_overlay<'a>(&'a self, group_name: &'a str, pos: Point) -> Element<'a, Message> {
        let menu_w = 248.0f32;
        let menu_h = 360.0f32;
        let left = pos
            .x
            .clamp(8.0, (self.window_size.width - menu_w - 12.0).max(8.0));
        let top = pos
            .y
            .clamp(86.0, (self.window_size.height - menu_h - 12.0).max(86.0));

        let sub_entry = self
            .state
            .subscriptions
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == group_name);

        let mut items = column![].spacing(1);
        if let Some((idx, sub)) = sub_entry {
            let has_url =
                sub.url.starts_with("http://") || sub.url.starts_with("https://");
            if has_url {
                items = items.push(Self::menu_row_btn(
                    "↻ Update Subscription",
                    "Ctrl+U",
                    Message::UpdateSubscription(idx),
                    false,
                ));
            }
            items = items.push(Self::menu_row_btn(
                "✎ Edit Group / Subscription",
                "",
                Message::EditGroupFromMenu(idx),
                false,
            ));
            if has_url {
                items = items.push(Self::menu_row_btn(
                    "Show Subscription QR",
                    "",
                    Message::ShowSubscriptionQr(idx),
                    false,
                ));
                items = items.push(Self::menu_row_btn(
                    "Copy Subscription URL",
                    "",
                    Message::CopySubscriptionUrl(idx),
                    false,
                ));
            }
            items = items.push(rule::horizontal(1));
        }

        items = items
            .push(Self::menu_row_btn(
                "Real-Delay Test Group",
                "Ctrl+Shift+G",
                Message::TestGroup(DiagnosticKind::RealDelay),
                false,
            ))
            .push(Self::menu_row_btn(
                "WebSocket (WS) Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Ws),
                false,
            ))
            .push(Self::menu_row_btn(
                "TCPing Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Tcping),
                false,
            ))
            .push(Self::menu_row_btn(
                "Packet Loss Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Loss),
                false,
            ))
            .push(Self::menu_row_btn(
                "Clear Group Test Results",
                "Ctrl+Shift+C",
                Message::ClearGroupTestResults,
                false,
            ))
            .push(rule::horizontal(1))
            .push(Self::menu_row_btn(
                "Manage / Add Groups...",
                "",
                Message::OpenModal(Modal::GroupsManager),
                false,
            ))
            .push(Self::menu_row_btn(
                if group_name == "Default" {
                    "Clear Default Group"
                } else {
                    "Delete Group"
                },
                "",
                Message::DeleteCurrentGroup,
                true,
            ));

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
            Modal::GeoShieldSettings => self.view_geoshield_modal(),
            Modal::GroupsManager => self.view_groups_modal(),
            Modal::NewProfile => self.view_new_profile_modal(),
            Modal::QrCode => self.view_qr_modal(),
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
            .style(move |t| {
                if selected {
                    theme::selected_card(t)
                } else {
                    theme::panel(t, 0.96)
                }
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
                text("Window Opacity:").width(Length::Fixed(120.0)).size(12),
                slider(
                    0.45f32..=1.0f32,
                    self.state.settings.window_opacity,
                    Message::WindowOpacityChanged,
                )
                .step(0.01f32)
                .width(Length::Fixed(200.0)),
                text(format!(
                    "{:.0}%",
                    (self.state.settings.window_opacity * 100.0).round()
                ))
                .size(12)
                .width(Length::Fixed(44.0)),
                text("(Wayland / X11 / Windows native opacity)")
                    .size(11)
                    .color(Color::from_rgb(0.60, 0.66, 0.73)),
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
                text_input("wss://echo.websocket.org/", &self.state.settings.ws_url)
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

    fn view_geoshield_modal(&self) -> Element<'_, Message> {
        let s = &self.state.settings;
        let running = self.runtime.is_running();
        let using_rcore = s.core == CoreEngine::Rcore;
        let active_preset = find_geoshield_preset_choice(&s.geoshield_preset);
        let active_poll = find_geoshield_poll_choice(s.geoshield_poll_secs);

        let (status_text, status_color) = if !using_rcore {
            (
                "Requires `rcore` core engine (switch Core in Settings -> Core Manager)",
                Color::from_rgb(0.95, 0.56, 0.30),
            )
        } else if s.geoshield_enabled && running {
            (
                "Active — OS elevation requested automatically just like TUN; restores cleanly on Stop",
                Color::from_rgb(0.28, 0.86, 0.50),
            )
        } else if s.geoshield_enabled {
            (
                "Enabled — will elevate & activate automatically when you click Start",
                Color::from_rgb(0.42, 0.76, 0.98),
            )
        } else {
            (
                "Disabled — turn on to sync OS timezone/locale, block WebRTC/IPv6 leaks & arm Kill Switch",
                Color::from_rgb(0.64, 0.70, 0.77),
            )
        };

        let left_col = column![
            text("Location & OS Alignment")
                .size(12)
                .color(Color::from_rgb(0.58, 0.78, 0.98)),
            checkbox(s.geoshield_sync_tz)
                .label("Timezone Sync (600 CLDR zones)")
                .on_toggle(Message::ToggleGeoShieldTz)
                .text_size(11.5),
            checkbox(s.geoshield_sync_locale)
                .label("Region & Locale Sync (249 GeoIDs)")
                .on_toggle(Message::ToggleGeoShieldLocale)
                .text_size(11.5),
            checkbox(s.geoshield_spoof_location)
                .label("OS Location Sensor Lockdown")
                .on_toggle(Message::ToggleGeoShieldLocation)
                .text_size(11.5),
            checkbox(s.geoshield_kill_switch)
                .label("Fail-Closed VPN Kill Switch")
                .on_toggle(Message::ToggleGeoShieldKillSwitch)
                .text_size(11.5),
        ]
        .spacing(7)
        .width(Length::FillPortion(1));

        let right_col = column![
            text("Network & Browser Leak Shield")
                .size(12)
                .color(Color::from_rgb(0.58, 0.78, 0.98)),
            checkbox(s.geoshield_webrtc)
                .label("WebRTC Policy + STUN Port Block")
                .on_toggle(Message::ToggleGeoShieldWebRtc)
                .text_size(11.5),
            checkbox(s.geoshield_webrtc_strict)
                .label("WebRTC Strict (disable_non_proxied_udp)")
                .on_toggle(Message::ToggleGeoShieldWebRtcStrict)
                .text_size(11.5),
            checkbox(s.geoshield_doh)
                .label("Zero-ECS Browser DoH (1.1.1.1 / 1.0.0.1)")
                .on_toggle(Message::ToggleGeoShieldDoh)
                .text_size(11.5),
            checkbox(s.geoshield_block_ipv6)
                .label("Block IPv6 Leaks on IPv4-Only Exits")
                .on_toggle(Message::ToggleGeoShieldIpv6)
                .text_size(11.5),
        ]
        .spacing(7)
        .width(Length::FillPortion(1));

        let bridge_hint = if s.geoshield_bridge_enabled && s.geoshield_bridge_port > 0 {
            format!("http://127.0.0.1:{} (GeoShield MV3 Companion API)", s.geoshield_bridge_port)
        } else {
            "Bridge disabled".into()
        };

        let mut footer = row![
            button(text("Run Leak Audit").size(11.5))
                .padding([6, 11])
                .style(|t, st| theme::action_pill(t, st, false))
                .on_press(Message::RunDiagnosticCurrent(DiagnosticKind::GeoShieldCheck)),
            button(text("Restore OS Defaults").size(11.5))
                .padding([6, 11])
                .style(|t, st| theme::action_pill(t, st, false))
                .on_press(Message::RestoreGeoShieldOsDefaults),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if running {
            footer = footer.push(
                button(text("Apply & Restart Core").size(11.5))
                    .padding([6, 13])
                    .style(|t, st| theme::action_pill(t, st, true))
                    .on_press(Message::ApplyGeoShieldAndRestart),
            );
        }
        footer = footer.push(
            button(text("Done").size(12))
                .padding([6, 15])
                .style(move |t, st| theme::action_pill(t, st, !running))
                .on_press(Message::CloseModal),
        );

        column![
            row![
                text("GeoShield Privacy Shield (100% Pure Rust Core)").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, st| theme::action_pill(t, st, false))
                    .on_press(Message::CloseModal),
            ]
            .align_y(Alignment::Center),
            text(status_text).size(11.5).color(status_color),
            rule::horizontal(1),
            row![
                checkbox(s.geoshield_enabled)
                    .label("Enable GeoShield Privacy Shield")
                    .on_toggle(Message::ToggleGeoShield)
                    .text_size(12.5),
                space::horizontal(),
                text("Quick Profile:")
                    .size(11)
                    .color(Color::from_rgb(0.62, 0.68, 0.75)),
                button(text("Max Privacy").size(11))
                    .padding([3, 9])
                    .style(|t, st| theme::range_button(t, st, false))
                    .on_press(Message::ApplyGeoShieldProfile(
                        GeoShieldQuickProfile::MaxPrivacy
                    )),
                button(text("Balanced").size(11))
                    .padding([3, 9])
                    .style(|t, st| theme::range_button(t, st, false))
                    .on_press(Message::ApplyGeoShieldProfile(
                        GeoShieldQuickProfile::Balanced
                    )),
                button(text("Minimal").size(11))
                    .padding([3, 9])
                    .style(|t, st| theme::range_button(t, st, false))
                    .on_press(Message::ApplyGeoShieldProfile(
                        GeoShieldQuickProfile::Minimal
                    )),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            row![
                text("Target Location:").width(Length::Fixed(122.0)).size(12),
                pick_list(
                    GEOSHIELD_PRESET_CHOICES,
                    Some(active_preset),
                    Message::GeoShieldPresetPicked,
                )
                .width(Length::Fill)
                .text_size(11.5),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            container(
                row![left_col, right_col]
                    .spacing(18)
                    .width(Length::Fill),
            )
            .padding(10)
            .width(Length::Fill)
            .style(|t| theme::panel(t, 0.96)),
            row![
                checkbox(s.geoshield_bridge_enabled)
                    .label("Browser Bridge")
                    .on_toggle(Message::ToggleGeoShieldBridge)
                    .text_size(11.5),
                text("Port:").size(11.5),
                text_input("47821", &self.geoshield_port_input)
                    .on_input(Message::GeoShieldPortChanged)
                    .width(Length::Fixed(72.0))
                    .size(11.5)
                    .padding([3, 6]),
                text(bridge_hint)
                    .size(10.5)
                    .color(Color::from_rgb(0.60, 0.66, 0.73)),
                space::horizontal(),
                text("Poll:").size(11.5),
                pick_list(
                    GEOSHIELD_POLL_CHOICES,
                    Some(active_poll),
                    Message::GeoShieldPollPicked,
                )
                .text_size(11)
                .padding([3, 7]),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1),
            footer,
        ]
        .spacing(10)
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
            let is_editing = self.editing_sub_idx == Some(idx);

            if is_editing {
                let has_http_url = self.edit_sub_url.trim().starts_with("http://")
                    || self.edit_sub_url.trim().starts_with("https://");
                let mut action_row = row![
                    text("Name:").size(11.5),
                    text_input("Group name", &self.edit_sub_name)
                        .on_input(Message::EditSubNameChanged)
                        .on_submit(Message::SaveEditSubscription(false))
                        .width(Length::Fixed(150.0))
                        .size(12),
                    text("Header:").size(11.5),
                    text_input("xray / sing-box", &self.edit_sub_header)
                        .on_input(Message::EditSubHeaderChanged)
                        .on_submit(Message::SaveEditSubscription(false))
                        .width(Length::Fixed(120.0))
                        .size(12),
                    space::horizontal(),
                    button(text("Save").size(11))
                        .padding([4, 10])
                        .style(|t, s| theme::action_pill(t, s, true))
                        .on_press(Message::SaveEditSubscription(false)),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                if has_http_url {
                    action_row = action_row.push(
                        button(text("Save & Update").size(11))
                            .padding([4, 10])
                            .style(|t, s| theme::range_button(t, s, true))
                            .on_press(Message::SaveEditSubscription(true)),
                    );
                }
                action_row = action_row.push(
                    button(text("Cancel").size(11))
                        .padding([4, 10])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::CancelEditSubscription),
                );

                let url_row = row![
                    text("URL:").size(11.5).width(Length::Fixed(36.0)),
                    text_input("Optional subscription URL (https://...)", &self.edit_sub_url)
                        .on_input(Message::EditSubUrlChanged)
                        .on_submit(Message::SaveEditSubscription(false))
                        .width(Length::Fill)
                        .size(12),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                list = list.push(
                    container(column![action_row, url_row].spacing(6))
                        .padding(10)
                        .width(Length::Fill)
                        .style(theme::selected_card),
                );
                continue;
            }

            let url_line = if sub.url.is_empty() {
                "Local group (no subscription URL)".to_string()
            } else {
                format!("{}  [Header: {}]", truncate_middle(&sub.url, 52), sub.header)
            };

            let mut info_col = column![
                text(format!("{}  ({node_count} nodes)", sub.name)).size(13),
                text(url_line)
                    .size(11)
                    .color(Color::from_rgb(0.64, 0.70, 0.77)),
            ]
            .spacing(2)
            .width(Length::Fill);

            if let Some(ref info) = sub.info {
                if let Some(summary) = format_sub_info_compact(info) {
                    info_col = info_col.push(
                        text(summary)
                            .size(10.5)
                            .color(Color::from_rgb(0.45, 0.78, 0.62)),
                    );
                }
            }

            let mut actions = row![
                button(text("Edit").size(11))
                    .padding([4, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::StartEditSubscription(idx)),
            ]
            .spacing(5)
            .align_y(Alignment::Center);
            if !sub.url.trim().is_empty() {
                actions = actions.push(
                    button(text("QR").size(11))
                        .padding([4, 9])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::ShowSubscriptionQr(idx)),
                );
            }
            actions = actions
                .push(
                    button(text(if updating { "Updating..." } else { "↻ Update" }).size(11))
                        .padding([4, 10])
                        .style(|t, s| theme::range_button(t, s, true))
                        .on_press(Message::UpdateSubscription(idx)),
                )
                .push(
                    button(text("Delete").size(11))
                        .padding([4, 10])
                        .style(|t, s| theme::menu_item(t, s, true))
                        .on_press(Message::DeleteSubscription(idx)),
                );

            list = list.push(
                container(
                    row![info_col, actions]
                        .spacing(8)
                        .align_y(Alignment::Center),
                )
                .padding(8)
                .width(Length::Fill)
                .style(|t| theme::panel(t, 0.96)),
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
                    .width(Length::Fill)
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
            scrollable(list).height(Length::Fixed(280.0)),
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
                button(text("Paste (Ctrl+V)").size(12))
                    .padding([6, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::RequestClipboardPaste),
                button(text("Import File...").size(12))
                    .padding([6, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::BrowseImportFile),
                button(text("Import QR Image...").size(12))
                    .padding([6, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::ImportQrImage),
                button(text("Scan Screen QR").size(12))
                    .padding([6, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::ScanScreenQr),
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
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .into()
    }

    fn open_qr_modal(&mut self, title: String, payload: String) {
        self.qr_modal_title = title;
        self.qr_modal_payload = payload.clone();
        match qr::encode_qr(&payload) {
            Ok(matrix) => {
                self.qr_modal_matrix = Some(matrix);
                self.qr_modal_error = None;
            }
            Err(e) => {
                self.qr_modal_matrix = None;
                self.qr_modal_error = Some(format!("{e:#}"));
            }
        }
        self.active_modal = Some(Modal::QrCode);
    }

    fn view_qr_modal(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = if let Some(ref matrix) = self.qr_modal_matrix {
            container(qr::qr_canvas(matrix))
                .padding(8)
                .center_x(Length::Fill)
                .into()
        } else {
            let err = self
                .qr_modal_error
                .as_deref()
                .unwrap_or("Unable to generate QR code for this entry.");
            container(
                text(err)
                    .size(12.5)
                    .color(Color::from_rgb(0.95, 0.46, 0.46)),
            )
            .padding(20)
            .center_x(Length::Fill)
            .into()
        };

        let mut footer = row![
            button(text("Copy Share Link").size(12))
                .padding([6, 12])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyQrPayload),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if self.qr_modal_matrix.is_some() {
            footer = footer.push(
                button(text("Export PNG...").size(12))
                    .padding([6, 14])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::ExportQrPng),
            );
        }
        footer = footer.push(
            button(text("Close").size(12))
                .padding([6, 14])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CloseModal),
        );

        column![
            row![
                text(format!("QR Code — {}", self.qr_modal_title)).size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1),
            body,
            text(truncate_middle(&self.qr_modal_payload, 86))
                .size(11)
                .color(Color::from_rgb(0.66, 0.72, 0.79)),
            footer,
        ]
        .spacing(10)
        .into()
    }
}

fn sanitize_filename(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        "rcore-qr".into()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn format_filtered_logs(
    entries: &[LogEntry],
    filter: LogFilter,
    configured_level: &str,
) -> String {
    let hide_debug_in_all = matches!(configured_level.trim(), "" | "info");
    let mut out = String::new();
    for entry in entries {
        let show = match filter {
            LogFilter::All => !(hide_debug_in_all && entry.level == LogLevelTag::Debug),
            LogFilter::Info => entry.level == LogLevelTag::Info,
            LogFilter::Warn => entry.level == LogLevelTag::Warn,
            LogFilter::Error => entry.level == LogLevelTag::Error,
            LogFilter::Debug => entry.level == LogLevelTag::Debug,
        };
        if !show {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&entry.text);
    }
    if out.is_empty() && filter == LogFilter::Debug {
        if matches!(configured_level.trim(), "warn" | "error" | "off") {
            return format!(
                "No debug logs captured (Log Level is set to '{configured_level}' — switch Level to 'debug' or 'trace' above to capture core debug logs)."
            );
        }
        return "No debug logs captured yet — start a profile to capture live core & GUI debug logs."
            .to_string();
    }
    out
}

fn detect_initial_status(engine: CoreEngine, custom: &str) -> String {
    match resolve_core_binary(engine, custom) {
        Some(p) => format!("Ready ({})", p.display()),
        None => "Not found — click ⬇ Download or Browse...".into(),
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 12 {
        return s.to_string();
    }
    let tail_len = 12usize.min(max_chars / 3);
    let head_len = max_chars.saturating_sub(tail_len + 3);
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}...{tail}")
}

fn format_utc_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

fn format_sub_expiry(expire: u64) -> (String, Color) {
    if expire == 0 {
        return ("∞".into(), Color::from_rgb(0.68, 0.74, 0.80));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let date = format_utc_date(expire);
    if expire <= now {
        (
            format!("Expired ({date})"),
            Color::from_rgb(0.95, 0.44, 0.44),
        )
    } else {
        let rem = expire - now;
        let days = rem / 86_400;
        let hours = (rem % 86_400) / 3600;
        if days > 0 {
            let color = if days <= 3 {
                Color::from_rgb(0.96, 0.72, 0.25)
            } else {
                Color::from_rgb(0.72, 0.78, 0.84)
            };
            (format!("{days}d left ({date})"), color)
        } else {
            (
                format!("{hours}h left ({date})"),
                Color::from_rgb(0.96, 0.72, 0.25),
            )
        }
    }
}

fn format_sub_info_compact(info: &SubscriptionInfo) -> Option<String> {
    let mut parts = Vec::new();
    let used = info.used_bytes();
    if let Some(total) = info.total {
        if total > 0 {
            let pct = ((used as f64 / total as f64) * 100.0).round() as u64;
            parts.push(format!(
                "{} / {} ({pct}%)",
                format_total_bytes(used),
                format_total_bytes(total)
            ));
        } else {
            parts.push(format!("{} / ∞", format_total_bytes(used)));
        }
    } else if info.upload.is_some() || info.download.is_some() {
        parts.push(format!("Used: {}", format_total_bytes(used)));
    }
    if let Some(exp) = info.expire {
        let (lbl, _) = format_sub_expiry(exp);
        parts.push(lbl);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("  •  "))
    }
}

fn open_external_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let allowed = trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("tg://")
        || trimmed.starts_with("mailto:");
    if !allowed {
        return Err("unsupported URL scheme".into());
    }
    #[cfg(target_os = "linux")]
    let res = std::process::Command::new("xdg-open").arg(trimmed).spawn();
    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(trimmed).spawn();
    #[cfg(windows)]
    let res = std::process::Command::new("explorer").arg(trimmed).spawn();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let res: std::io::Result<std::process::Child> =
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "unsupported OS"));

    res.map(|_| ()).map_err(|e| e.to_string())
}

fn unlock_badge_color(tag: &str) -> Color {
    match tag {
        "GPT" => Color::from_rgb(0.24, 0.84, 0.56),
        "CLD" => Color::from_rgb(0.95, 0.64, 0.28),
        "GEM" => Color::from_rgb(0.45, 0.68, 0.98),
        "YT" => Color::from_rgb(0.95, 0.36, 0.38),
        "NF" => Color::from_rgb(0.92, 0.26, 0.34),
        "SPT" => Color::from_rgb(0.24, 0.82, 0.42),
        "TT" => Color::from_rgb(0.28, 0.84, 0.92),
        "GH" => Color::from_rgb(0.76, 0.62, 0.96),
        _ => Color::from_rgb(0.66, 0.76, 0.86),
    }
}

/// Parse live connection log lines from `rcore` (e.g. `09:32:10.299 [INFO] [tun/tcp] src -> dst (host) [direct]`)
/// or `sing-box` (`inbound connection to ...` / `outbound connection to ...`).
fn parse_connection_log(line: &str) -> Option<ConnectionEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let time_tok = trimmed
        .split_whitespace()
        .next()
        .filter(|t| t.len() >= 8 && t.as_bytes().get(2) == Some(&b':'))
        .map(|t| t.chars().take(8).collect::<String>())
        .unwrap_or_else(|| "--:--:--".into());

    let failed = trimmed.contains("[ERROR]") || trimmed.contains("failed:");

    // Pattern 1: rcore log formats:
    //   a) `[socks5] CONNECT example.com:443 -> [proxy]` or `[http] CONNECT example.com:443 -> [proxy]`
    //   b) `[socks5] 127.0.0.1:52341 -> example.com:443 [proxy]`
    //   c) `[tun/tcp] 172.19.0.1:123 -> 198.51.100.10:443 (example.com) [direct]`
    if let Some((lhs, rhs)) = trimmed.split_once("->") {
        let proto = ["tun/tcp", "tun/udp", "socks5", "http", "mixed", "dns"]
            .iter()
            .find(|p| trimmed.contains(&format!("[{p}]")))
            .copied()
            .unwrap_or("tcp");

        let lhs_trim = lhs.trim();
        let rhs_trim = rhs.trim();

        // Format (a): `... CONNECT <target> -> [<tag>]`
        if let Some((_, connect_dst)) = lhs_trim.rsplit_once("CONNECT ") {
            let destination = connect_dst.split_whitespace().next().unwrap_or("").trim();
            if destination.is_empty() {
                return None;
            }
            let outbound = extract_bracket_outbound(rhs_trim);
            return Some(ConnectionEntry {
                destination: destination.to_string(),
                protocol: proto.to_string(),
                outbound: outbound.to_string(),
                app: String::new(),
                src_port: None,
                from_socket: false,
                hits: 1,
                last_seen: time_tok,
                failed,
            });
        }

        // Format (b)/(c): `<src_ip>:<src_port> -> <dst> [(domain)] [<tag>]`
        let src_port = lhs_trim
            .split_whitespace()
            .last()
            .and_then(|tok| tok.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok());

        let rhs_clean = rhs_trim.strip_prefix("CONNECT ").unwrap_or(rhs_trim).trim();
        let mut tokens = rhs_clean.split_whitespace();
        let raw_addr = tokens.next().unwrap_or("");
        if raw_addr.is_empty() || raw_addr.starts_with('[') {
            return None;
        }

        // Prefer sniffed domain inside parentheses if present: `198.51.100.10:443 (example.com)`
        let mut destination = raw_addr.to_string();
        if let Some(open) = rhs_clean.find('(') {
            if let Some(close) = rhs_clean[open + 1..].find(')') {
                let host = rhs_clean[open + 1..open + 1 + close].trim();
                if !host.is_empty() && !host.contains(' ') {
                    if let Some((_, port)) = raw_addr.rsplit_once(':') {
                        destination = format!("{host}:{port}");
                    } else {
                        destination = host.to_string();
                    }
                }
            }
        }

        let outbound = extract_bracket_outbound(rhs_clean);

        return Some(ConnectionEntry {
            destination,
            protocol: proto.to_string(),
            outbound: outbound.to_string(),
            app: String::new(),
            src_port,
            from_socket: false,
            hits: 1,
            last_seen: time_tok,
            failed,
        });
    }

    // Pattern 2: sing-box log format: `outbound/vless[proxy]: outbound connection to example.com:443`
    if let Some((_, dst_part)) = trimmed.split_once("connection to ") {
        let dest = dst_part.split_whitespace().next()?.trim().to_string();
        if dest.is_empty() {
            return None;
        }
        let outbound = extract_bracket_outbound(trimmed);
        let proto = if trimmed.contains("udp") { "udp" } else { "tcp" };
        return Some(ConnectionEntry {
            destination: dest,
            protocol: proto.to_string(),
            outbound: outbound.to_string(),
            app: String::new(),
            src_port: None,
            from_socket: false,
            hits: 1,
            last_seen: time_tok,
            failed,
        });
    }

    None
}

fn extract_bracket_outbound(s: &str) -> &str {
    if s.contains("[direct]") {
        "direct"
    } else if s.contains("[block]") || s.contains("[reject]") {
        "block"
    } else if s.contains("[proxy]") {
        "proxy"
    } else if let Some(bstart) = s.rfind('[') {
        s[bstart + 1..]
            .split(']')
            .next()
            .filter(|x| !x.is_empty() && x.len() <= 20)
            .unwrap_or("proxy")
    } else {
        "proxy"
    }
}

fn current_hms_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[cfg(target_os = "linux")]
fn read_process_rss_mb(pid: Option<u32>) -> Option<f64> {
    let path = match pid {
        Some(p) => format!("/proc/{p}/status"),
        None => "/proc/self/status".to_string(),
    };
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn read_process_rss_mb(_pid: Option<u32>) -> Option<f64> {
    None
}

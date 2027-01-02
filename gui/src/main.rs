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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iced::event::{self, Event, Status};
use iced::font;
use iced::keyboard;
use iced::widget::{
    button, canvas, checkbox, column, container, mouse_area, opaque, operation, pick_list, row,
    rule, scrollable, slider, space, stack, text, text_editor, text_input, Id,
};
use iced::{
    clipboard, mouse, time, window, Alignment, Color, Element, Font, Length, Padding, Pixels,
    Point, Size, Subscription, Task, Theme,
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
use icons::{connection_ring, filter_icon, nav_icon, pill_switch, NavGlyph};
use profile::{
    contains_slipnet_enc_uri, decrypt_slipnet_bundle, find_geoshield_poll_choice,
    find_geoshield_preset_choice, find_slipnet_bundle_enc_uri, generate_runtime_config,
    parse_bulk_profiles, parse_profile_input, AppTheme, CoreEngine, EditorProtocol,
    GeoShieldPollChoice, GeoShieldPresetChoice, PersistedState, Profile, ProfileEditor,
    RoutingMode, SubscriptionInfo, SubscriptionItem, SystemProxyMode, DEFAULT_FONT_SIZE,
    GEOSHIELD_POLL_CHOICES, GEOSHIELD_PRESET_CHOICES, MAX_FONT_SIZE, MIN_FONT_SIZE,
};
use tray::{build_window_icon_rgba, TrayAction, TrayController, TrayState};

const VAZIR_BOLD_BYTES: &[u8] = include_bytes!("../assets/Vazirmatn-Bold.ttf");
const VAZIR_BOLD_FONT: Font = Font {
    family: font::Family::Name("Vazirmatn"),
    weight: font::Weight::Bold,
    ..Font::DEFAULT
};

const PROFILE_ROW_H: f32 = 34.0;
const LOG_LINE_H: f32 = 18.0;
const CONN_ROW_H: f32 = 30.0;
const VIRTUAL_OVERSCAN: usize = 18;
const VIRTUAL_RECENTER_MARGIN: usize = 6;

const SCROLL_PROFILES_ID: &str = "profiles_scroll";
const SCROLL_LOGS_ID: &str = "logs_scroll";
const SCROLL_CONNS_ID: &str = "conns_scroll";
const SCROLL_DIAG_ID: &str = "diag_scroll";
const SCROLL_STATS_ID: &str = "stats_scroll";
const SCROLL_SETTINGS_GENERAL_ID: &str = "settings_general_scroll";
const SCROLL_SETTINGS_CORE_ID: &str = "settings_core_scroll";
const SCROLL_PROXY_ID: &str = "proxy_scroll";
const SCROLL_CORES_MODAL_ID: &str = "cores_modal_scroll";

/// Hysteresis-based virtual viewport windowing: slides `win_start` only when scroll offset nears
/// the edge of the overscan buffer so rows remain rock-steady with zero flicker or jump.
fn update_virtual_window(scroll_y: f32, view_h: f32, row_h: f32, win_start: &mut usize) {
    let top_vis = (scroll_y / row_h).floor().max(0.0) as usize;
    let vis_rows = (view_h / row_h).ceil().max(12.0) as usize;
    let cur_start = *win_start;
    let cur_end = cur_start.saturating_add(vis_rows + VIRTUAL_OVERSCAN * 2);
    let need_shift = (cur_start > 0 && top_vis < cur_start.saturating_add(VIRTUAL_RECENTER_MARGIN))
        || top_vis.saturating_add(vis_rows + VIRTUAL_RECENTER_MARGIN) > cur_end;
    if need_shift {
        *win_start = top_vis.saturating_sub(VIRTUAL_OVERSCAN);
    }
}

/// Lock-free cursor tracker updated directly inside `event::listen_with` without emitting
/// Iced `Message`s on every mouse-move pixel — keeps software scrolling silky smooth!
static LAST_CURSOR_BITS: AtomicU64 = AtomicU64::new(0);
static CTRL_HELD: AtomicBool = AtomicBool::new(false);

fn store_cursor_pos(p: Point) {
    let bits = ((p.x.to_bits() as u64) << 32) | (p.y.to_bits() as u64);
    LAST_CURSOR_BITS.store(bits, Ordering::Relaxed);
}

fn load_cursor_pos() -> Point {
    let bits = LAST_CURSOR_BITS.load(Ordering::Relaxed);
    if bits == 0 {
        return Point::new(260.0, 200.0);
    }
    let x = f32::from_bits((bits >> 32) as u32);
    let y = f32::from_bits(bits as u32);
    Point::new(x, y)
}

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
        size: Size::new(1160.0, 760.0),
        min_size: Some(Size::new(900.0, 600.0)),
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
        .font(VAZIR_BOLD_BYTES)
        .default_font(VAZIR_BOLD_FONT)
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavSection {
    Home,
    Profiles,
    Activity,
    Proxy,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityTab {
    Connections,
    Logs,
    Diagnostics,
    RuntimeStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyTab {
    GeoShield,
    Routing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    General,
    CoreEngine,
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
    QrCode,
    EditProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorTab {
    Fields,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorField {
    Name,
    Group,
    Address,
    Port,
    Uuid,
    Password,
    Username,
    Flow,
    Method,
    AlterId,
    Network,
    Host,
    Path,
    Security,
    Sni,
    Alpn,
    Fingerprint,
    PublicKey,
    ShortId,
    PrivateKey,
    PreSharedKey,
    LocalAddress,
    Reserved,
    Mtu,
    Keepalive,
    ObfsPassword,
    UpMbps,
    DownMbps,
    Resolvers,
    Doh,
    Dot,
    ClientIdSize,
    Backend,
    DncDirect,
    DncTcpResolver,
    DncCarrier,
    DncScan,
    DncPps,
    DncCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorBoolField {
    AllowInsecure,
    Noiz,
    DncStealth,
    DncFullTag,
    DncHunt,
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

fn is_http_subscription_url(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && !t.contains('\n')
        && !t.contains('\r')
        && !t.contains(' ')
        && (t.starts_with("http://") || t.starts_with("https://"))
}

struct App {
    state: PersistedState,
    runtime: Arc<CoreRuntime>,
    traffic: TrafficTracker,
    graph_window: GraphWindow,
    last_traffic_tick: Instant,
    active_section: NavSection,
    activity_tab: ActivityTab,
    proxy_tab: ProxyTab,
    settings_tab: SettingsTab,
    context_menu: Option<(u64, Point)>,
    group_menu: Option<(String, Point)>,
    active_modal: Option<Modal>,
    selected_group: String,
    selected_profile_ids: BTreeSet<u64>,
    show_search: bool,
    search_query: String,
    /// Unified inline drawer inside Profiles for adding configs, share links, JSON, OR subscriptions together!
    show_add_drawer: bool,
    unified_add_input: String,
    unified_group_input: String,
    sub_header_input: String,
    /// Inline group/subscription editor directly inside Profiles (zero popup windows!).
    editing_sub_idx: Option<usize>,
    edit_sub_name: String,
    edit_sub_url: String,
    edit_sub_header: String,
    /// Inline password prompt when importing a `slipnet-bundle-enc://` password-encrypted bundle.
    pending_enc_bundle: Option<(String, String)>,
    enc_bundle_password_input: String,
    enc_bundle_busy: bool,
    enc_bundle_error: Option<String>,
    /// NekoRay / Throne / SlipNet-style Config Editor modal state
    profile_editor: Option<ProfileEditor>,
    editor_tab: EditorTab,
    editor_raw_content: text_editor::Content,
    editor_tor_bridges_content: text_editor::Content,
    editor_error: Option<String>,
    qr_modal_title: String,
    qr_modal_payload: String,
    qr_modal_matrix: Option<qr::QrMatrix>,
    qr_modal_error: Option<String>,
    socks_port_input: String,
    http_port_input: String,
    geoshield_port_input: String,
    diag_count_input: String,
    diag_timeout_input: String,
    log_filter: LogFilter,
    log_snapshot: Vec<LogEntry>,
    filtered_log_lines: Vec<String>,
    logs_dirty: bool,
    diag_output: String,
    diag_busy: bool,
    profiles_scroll_y: f32,
    profiles_view_h: f32,
    profiles_win_start: usize,
    conns_scroll_y: f32,
    conns_view_h: f32,
    conns_win_start: usize,
    logs_scroll_y: f32,
    logs_view_h: f32,
    logs_win_start: usize,
    connections: Vec<ConnectionEntry>,
    conn_filter: String,
    last_parsed_log_text: Option<String>,
    active_vpn_apps: Vec<proc_apps::AppVpnUsage>,
    port_app_cache: HashMap<u16, String>,
    last_app_scan: Instant,
    fx_logged: bool,
    active_exit_info: Option<ExitGeoInfo>,
    checking_exit_ids: BTreeSet<u64>,
    checking_unlock_ids: BTreeSet<u64>,
    testing_speed_ids: BTreeSet<u64>,
    peak_down_bps: f64,
    peak_up_bps: f64,
    core_versions: [(CoreEngine, String); 3],
    downloading_cores: BTreeSet<u8>,
    updating_subs: BTreeSet<usize>,
    testing_ids: BTreeSet<u64>,
    status_note: String,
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
    WindowEffectsApplied(Option<String>),
    WindowCloseRequested(window::Id),
    ShowWindow,
    HideToTray,
    ExitApp,
    WindowResized(Size),
    SelectSection(NavSection),
    SwitchActivityTab(ActivityTab),
    SwitchProxyTab(ProxyTab),
    SwitchSettingsTab(SettingsTab),
    ProfilesScrolled(f32, f32),
    ConnsScrolled(f32, f32),
    LogsScrolled(f32, f32),
    WheelScrollBoost(f32),
    ClosePopups,
    CloseModal,
    SetGraphWindow(GraphWindow),
    GroupTabLeftClick(String),
    GroupTabRightClick(String),
    OpenGroupMenu(String),
    EditGroupFromMenu(usize),
    CopySubscriptionUrl(usize),
    ToggleSearch,
    SearchChanged(String),
    ToggleAddDrawer,
    UnifiedAddInputChanged(String),
    UnifiedGroupInputChanged(String),
    SubHeaderChanged(String),
    SubmitUnifiedAdd,
    RowLeftClick(u64),
    RowDoubleClick(u64),
    RowRightClick(u64),
    OpenRowMenu(u64),
    SelectAllProfiles,
    RequestClipboardPaste,
    ClipboardRead(Option<String>),
    EncBundlePasswordChanged(String),
    SubmitEncBundlePassword,
    EncBundleDecrypted(String, Result<String, String>),
    CancelEncBundlePrompt,
    CopyProfileLink(u64),
    OpenAddDncModal,
    OpenEditProfile(u64),
    EditProfileTab(EditorTab),
    EditProfileField(EditorField, String),
    EditProfileBool(EditorBoolField, bool),
    EditProfileTorBridges(text_editor::Action),
    EditProfileRawAction(text_editor::Action),
    EditProfileSyncRaw,
    EditProfileConvertJson,
    SaveEditProfile(bool),
    BrowseImportFile,
    ImportFileLoaded(Option<(String, String)>),
    ShowProfileQr(u64),
    ShowSubscriptionQr(usize),
    ExportQrPng,
    QrPngExported(Option<Result<String, String>>),
    ImportQrImage,
    ScanScreenQr,
    QrDecoded(Result<Vec<String>, String>),
    CopyQrPayload,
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
    RunDiagnosticOnProfile(u64, DiagnosticKind),
    RunDiagnosticInActivity(DiagnosticKind),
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
    DiagCountChanged(String),
    DiagTimeoutChanged(String),
    CustomDirectChanged(String),
    CustomProxyChanged(String),
    CustomBlockChanged(String),
    ThemeSelected(AppTheme),
    FontSizeChanged(f32),
    WindowOpacityChanged(f32),
    ToggleWindowBlur(bool),
    LogFilterChanged(LogFilter),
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
    CopyDiag,
    ClearDiag,
    GlobalShortcut(GlobalKeyAction),
}

#[derive(Debug, Clone, Copy)]
enum GlobalKeyAction {
    Section(NavSection),
    SelectAll,
    CopySelected,
    EditSelected,
    Paste,
    OpenFile,
    ToggleAdd,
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
        let first_group = state
            .profiles
            .first()
            .map(|p| p.group.clone())
            .unwrap_or_else(|| "Default".into());
        if state.selected_profile_id.is_none() {
            state.selected_profile_id = state.profiles.first().map(|p| p.id);
        }
        let mut selected_profile_ids = BTreeSet::new();
        if let Some(id) = state.selected_profile_id {
            selected_profile_ids.insert(id);
        }

        let runtime = Arc::new(CoreRuntime::new());
        runtime.push_log(
            LogLevelTag::Info,
            format!(
                "[gui] rcore-gui ready — core: {} (Ctrl+V pastes configs OR subscription URLs)",
                state.settings.core.short_label()
            ),
        );
        runtime.push_log(
            LogLevelTag::Debug,
            format!(
                "[DEBUG] [gui] initialized: os={} core={} log_level={} tun={} sysproxy={} blur={} opacity={:.0}% font={:.1}px",
                std::env::consts::OS,
                state.settings.core.binary_name(),
                state.settings.log_level,
                state.settings.system_tun,
                state.settings.system_proxy,
                state.settings.window_blur,
                (state.settings.window_opacity * 100.0).round(),
                state.settings.font_size,
            ),
        );

        let socks_port_input = state.settings.socks_port.to_string();
        let http_port_input = state.settings.http_port.to_string();
        let geoshield_port_input = state.settings.geoshield_bridge_port.to_string();
        let diag_count_input = state.settings.diag_count.clamp(1, 50).to_string();
        let diag_timeout_input = state.settings.diag_timeout.clamp(2, 30).to_string();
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

        let initial_diag = "Customize HTTP URL, WebSocket URL, probe count (-n), and timeout (-t) above, then run any diagnostic against your selected profile.".to_string();
        let initial_logs: Vec<LogEntry> = runtime
            .logs
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        let initial_log_lines =
            collect_filtered_log_lines(&initial_logs, LogFilter::All, &state.settings.log_level);

        let (main_id, open_window_task) = window::open(build_window_settings());

        let app = Self {
            state,
            runtime,
            traffic: TrafficTracker::new(),
            graph_window: GraphWindow::OneMin,
            last_traffic_tick: Instant::now(),
            active_section: NavSection::Home,
            activity_tab: ActivityTab::Connections,
            proxy_tab: ProxyTab::GeoShield,
            settings_tab: SettingsTab::General,
            context_menu: None,
            group_menu: None,
            active_modal,
            selected_group: first_group,
            selected_profile_ids,
            show_search: false,
            search_query: String::new(),
            show_add_drawer: false,
            unified_add_input: String::new(),
            unified_group_input: String::new(),
            sub_header_input: "xray".into(),
            editing_sub_idx: None,
            edit_sub_name: String::new(),
            edit_sub_url: String::new(),
            edit_sub_header: String::new(),
            pending_enc_bundle: None,
            enc_bundle_password_input: String::new(),
            enc_bundle_busy: false,
            enc_bundle_error: None,
            profile_editor: None,
            editor_tab: EditorTab::Fields,
            editor_raw_content: text_editor::Content::new(),
            editor_tor_bridges_content: text_editor::Content::new(),
            editor_error: None,
            qr_modal_title: String::new(),
            qr_modal_payload: String::new(),
            qr_modal_matrix: None,
            qr_modal_error: None,
            socks_port_input,
            http_port_input,
            geoshield_port_input,
            diag_count_input,
            diag_timeout_input,
            log_filter: LogFilter::All,
            log_snapshot: initial_logs,
            filtered_log_lines: initial_log_lines,
            logs_dirty: false,
            diag_output: initial_diag,
            diag_busy: false,
            profiles_scroll_y: 0.0,
            profiles_view_h: 480.0,
            profiles_win_start: 0,
            conns_scroll_y: 0.0,
            conns_view_h: 440.0,
            conns_win_start: 0,
            logs_scroll_y: 0.0,
            logs_view_h: 460.0,
            logs_win_start: 0,
            connections: Vec::new(),
            conn_filter: String::new(),
            last_parsed_log_text: None,
            active_vpn_apps: Vec::new(),
            port_app_cache: HashMap::new(),
            last_app_scan: Instant::now() - Duration::from_secs(5),
            fx_logged: false,
            active_exit_info: None,
            checking_exit_ids: BTreeSet::new(),
            checking_unlock_ids: BTreeSet::new(),
            testing_speed_ids: BTreeSet::new(),
            peak_down_bps: 0.0,
            peak_up_bps: 0.0,
            core_versions,
            downloading_cores: BTreeSet::new(),
            updating_subs: BTreeSet::new(),
            testing_ids: BTreeSet::new(),
            status_note: "Disconnected".into(),
            window_size: Size::new(1160.0, 760.0),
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
            "{prefix}rcore — {}",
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

    fn is_light(&self) -> bool {
        self.state.settings.theme == AppTheme::Light
    }

    fn font_scale(&self) -> f32 {
        (self.state.settings.font_size / DEFAULT_FONT_SIZE).clamp(0.75, 1.75)
    }

    /// Scale a base font size (authored for the default 12 px base) according to Settings -> Font Size.
    fn fs(&self, base: f32) -> f32 {
        ((base * self.font_scale()) * 2.0).round() * 0.5
    }

    fn profile_row_h(&self) -> f32 {
        (PROFILE_ROW_H * self.font_scale().max(1.0)).round()
    }

    fn log_line_h(&self) -> f32 {
        (LOG_LINE_H * self.font_scale().max(0.85)).round()
    }

    fn conn_row_h(&self) -> f32 {
        (CONN_ROW_H * self.font_scale().max(1.0)).round()
    }

    fn apply_fx_task(&self, id: window::Id) -> Task<Message> {
        window_fx::apply_window_effects(
            id,
            self.state.settings.window_opacity,
            self.state.settings.window_blur,
            self.is_light(),
        )
        .map(Message::WindowEffectsApplied)
    }

    fn window_style(&self, theme: &Theme) -> iced::theme::Style {
        iced::theme::Style {
            background_color: Color::TRANSPARENT,
            text_color: theme.palette().text,
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            // 1s tick matches traffic sampling & keeps software rendering CPU/scroll overhead minimal
            time::every(Duration::from_millis(1000)).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
            event::listen_with(|ev, status, id| match ev {
                Event::Window(window::Event::Opened { .. }) => Some(Message::WindowOpened(id)),
                Event::Mouse(mouse::Event::CursorMoved { position }) => {
                    // Store cursor position atomically without triggering any UI redraw!
                    store_cursor_pos(position);
                    None
                }
                Event::Mouse(mouse::Event::WheelScrolled { delta })
                    if status == Status::Captured =>
                {
                    // Iced 0.14 natively scrolls only 60px per wheel line; boost to ~200px/notch
                    // (and 2.5x on pixel-delta trackpads/wheels) for crisp, fast scrolling.
                    let extra_dy = match delta {
                        mouse::ScrollDelta::Lines { y, .. } if y.abs() > 0.001 => -y * 140.0,
                        mouse::ScrollDelta::Pixels { y, .. } if y.abs() > 0.001 => -y * 1.5,
                        _ => 0.0,
                    };
                    if extra_dy.abs() > 0.5 {
                        Some(Message::WheelScrollBoost(extra_dy))
                    } else {
                        None
                    }
                }
                Event::Keyboard(keyboard::Event::ModifiersChanged(mods)) => {
                    CTRL_HELD.store(mods.command(), Ordering::Relaxed);
                    None
                }
                Event::Window(window::Event::Resized(size)) => Some(Message::WindowResized(size)),
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key, modifiers, ..
                }) => {
                    if matches!(key.as_ref(), keyboard::Key::Named(keyboard::key::Named::Escape)) {
                        return Some(Message::GlobalShortcut(GlobalKeyAction::Escape));
                    }
                    if status != Status::Ignored {
                        return None;
                    }
                    let cmd = modifiers.command();
                    let shift = modifiers.shift();
                    match key.as_ref() {
                        keyboard::Key::Character(c) if cmd && !shift => {
                            match c.to_ascii_lowercase().as_str() {
                                "1" => Some(Message::GlobalShortcut(GlobalKeyAction::Section(
                                    NavSection::Home,
                                ))),
                                "2" => Some(Message::GlobalShortcut(GlobalKeyAction::Section(
                                    NavSection::Profiles,
                                ))),
                                "3" => Some(Message::GlobalShortcut(GlobalKeyAction::Section(
                                    NavSection::Activity,
                                ))),
                                "4" => Some(Message::GlobalShortcut(GlobalKeyAction::Section(
                                    NavSection::Proxy,
                                ))),
                                "5" => Some(Message::GlobalShortcut(GlobalKeyAction::Section(
                                    NavSection::Settings,
                                ))),
                                "a" => Some(Message::GlobalShortcut(GlobalKeyAction::SelectAll)),
                                "c" => Some(Message::GlobalShortcut(GlobalKeyAction::CopySelected)),
                                "e" => Some(Message::GlobalShortcut(GlobalKeyAction::EditSelected)),
                                "v" => Some(Message::GlobalShortcut(GlobalKeyAction::Paste)),
                                "o" => Some(Message::GlobalShortcut(GlobalKeyAction::OpenFile)),
                                "n" => Some(Message::GlobalShortcut(GlobalKeyAction::ToggleAdd)),
                                "u" => Some(Message::GlobalShortcut(GlobalKeyAction::UpdateSub)),
                                _ => None,
                            }
                        }
                        keyboard::Key::Character(c) if cmd && shift => {
                            match c.to_ascii_lowercase().as_str() {
                                "g" => Some(Message::GlobalShortcut(
                                    GlobalKeyAction::TestGroupDelay,
                                )),
                                "c" => Some(Message::GlobalShortcut(
                                    GlobalKeyAction::ClearGroupTests,
                                )),
                                _ => None,
                            }
                        }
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

    fn select_single_profile(&mut self, id: u64) {
        self.state.selected_profile_id = Some(id);
        self.selected_profile_ids.clear();
        self.selected_profile_ids.insert(id);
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
        if let Some(pos) = out.iter().position(|g| g == "Default") {
            let def = out.remove(pos);
            out.insert(0, def);
        }
        out
    }

    fn next_import_sub_name(&self) -> String {
        let existing = self.groups_list();
        if !existing.iter().any(|g| g == "import_sub") {
            return "import_sub".into();
        }
        for i in 2..=999 {
            let cand = format!("import_sub_{i}");
            if !existing.iter().any(|g| g == &cand) {
                return cand;
            }
        }
        "import_sub".into()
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
                self.status_note = format!("Connected: {}", profile.name);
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
        self.status_note = "Disconnected".into();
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
        // Password-encrypted SlipNet bundle (`slipnet-bundle-enc://...`): prompt inline for password!
        if let Some(bundle_uri) = find_slipnet_bundle_enc_uri(raw) {
            self.pending_enc_bundle = Some((bundle_uri, group.to_string()));
            self.enc_bundle_password_input.clear();
            self.enc_bundle_busy = false;
            self.enc_bundle_error = None;
            self.active_section = NavSection::Profiles;
            self.status_note =
                "Encrypted SlipNet bundle detected — enter password to decrypt & import".into();
            self.runtime
                .push_log(LogLevelTag::Info, format!("[gui] {}", self.status_note));
            return 0;
        }

        let mut next_id = self.state.next_id.max(1);
        let added = parse_bulk_profiles(raw, group, &mut next_id);
        let count = added.len();
        if count == 0 {
            if contains_slipnet_enc_uri(raw) {
                self.status_note = "slipnet-enc:// is locked with SlipNet's private build key (not a password) — export an unlocked slipnet:// link or password-encrypted slipnet-bundle-enc:// bundle".into();
                self.runtime
                    .push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_note));
            } else {
                self.status_note = "Clipboard/input has no valid proxy link or sing-box JSON".into();
                self.runtime
                    .push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_note));
            }
        } else {
            self.state.next_id = next_id;
            let first_id = added[0].id;
            self.state.profiles.extend(added);
            self.select_single_profile(first_id);
            self.selected_group = group.to_string();
            self.status_note = format!("Added {count} profile(s) to '{group}'");
            self.runtime
                .push_log(LogLevelTag::Info, format!("[gui] {}", self.status_note));
            self.save_state();
        }
        count
    }

    /// Create a subscription group (defaults to `import_sub` if name is empty), switch to it,
    /// start fetching its nodes, and open the inline rename bar right in Profiles (no popup window!).
    fn add_and_fetch_subscription(
        &mut self,
        requested_name: Option<String>,
        url: String,
        header: String,
        open_inline_rename: bool,
    ) -> Task<Message> {
        let name = requested_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.next_import_sub_name());
        let hdr = {
            let h = header.trim();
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
            header: hdr.clone(),
            info: None,
        });
        self.selected_group = name.clone();
        self.active_section = NavSection::Profiles;
        if open_inline_rename {
            self.editing_sub_idx = Some(idx);
            self.edit_sub_name = name.clone();
            self.edit_sub_url = url.clone();
            self.edit_sub_header = hdr.clone();
        }
        self.save_state();

        if is_http_subscription_url(&url) {
            self.updating_subs.insert(idx);
            self.status_note = format!("Importing subscription '{name}'...");
            self.runtime.push_log(
                LogLevelTag::Info,
                format!("[sub] importing '{name}' ({url})..."),
            );
            return Task::perform(
                async move {
                    fetch_subscription_http(url, hdr)
                        .await
                        .map_err(|e| format!("{e:#}"))
                },
                move |res| Message::SubscriptionFetched(idx, res),
            );
        }
        self.status_note = format!("Created group '{name}'");
        Task::none()
    }

    fn rebuild_log_lines(&mut self) {
        self.filtered_log_lines = collect_filtered_log_lines(
            &self.log_snapshot,
            self.log_filter,
            &self.state.settings.log_level,
        );
        self.logs_dirty = false;
    }

    fn sync_logs_if_visible(&mut self) {
        if self.window_hidden
            || self.active_section != NavSection::Activity
            || self.activity_tab != ActivityTab::Logs
        {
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
        if logs_changed || self.logs_dirty {
            self.rebuild_log_lines();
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
        let viewing_conns = self.active_section == NavSection::Activity
            && self.activity_tab == ActivityTab::Connections;
        let min_interval = if force {
            Duration::from_millis(450)
        } else if viewing_conns {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(3)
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
        self.diag_output = out;
    }

    fn spawn_diagnostic(
        &mut self,
        profile: Profile,
        kind: DiagnosticKind,
        switch_to_activity: bool,
    ) -> Task<Message> {
        self.testing_ids.insert(profile.id);
        self.diag_busy = true;
        if switch_to_activity {
            self.active_section = NavSection::Activity;
            self.activity_tab = ActivityTab::Diagnostics;
        }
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
        let count = self.state.settings.diag_count.clamp(1, 50);
        let timeout_s = self.state.settings.diag_timeout.clamp(2, 30);
        Task::perform(
            run_rcore_diagnostic(rcore_path, profile, kind, diag_url, ws_url, count, timeout_s),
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
                    self.status_note = "Disconnected".into();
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
                self.apply_fx_task(id)
            }
            Message::WindowEffectsApplied(info) => {
                if let Some(msg) = info {
                    if !self.fx_logged {
                        self.fx_logged = true;
                        self.runtime
                            .push_log(LogLevelTag::Info, format!("[ui] {msg}"));
                    }
                }
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.tray.is_some() {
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
                    Task::batch([window::gain_focus(id), self.apply_fx_task(id)])
                } else {
                    let (new_id, open_task) = window::open(build_window_settings());
                    self.main_window_id = Some(new_id);
                    open_task.map(Message::WindowOpened)
                }
            }
            Message::HideToTray => {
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
            Message::WindowResized(sz) => {
                self.window_size = sz;
                Task::none()
            }
            Message::SelectSection(sec) => {
                self.context_menu = None;
                self.group_menu = None;
                self.active_section = sec;
                if sec == NavSection::Activity && self.activity_tab == ActivityTab::Logs {
                    self.logs_dirty = true;
                    self.sync_logs_if_visible();
                }
                Task::none()
            }
            Message::SwitchActivityTab(t) => {
                self.active_section = NavSection::Activity;
                self.activity_tab = t;
                if t == ActivityTab::Logs {
                    self.logs_dirty = true;
                    self.sync_logs_if_visible();
                }
                Task::none()
            }
            Message::SwitchProxyTab(t) => {
                self.proxy_tab = t;
                Task::none()
            }
            Message::SwitchSettingsTab(t) => {
                self.settings_tab = t;
                Task::none()
            }
            Message::ProfilesScrolled(y, h) => {
                self.profiles_scroll_y = y.max(0.0);
                if h > 60.0 {
                    self.profiles_view_h = h;
                }
                let row_h = self.profile_row_h();
                update_virtual_window(
                    self.profiles_scroll_y,
                    self.profiles_view_h,
                    row_h,
                    &mut self.profiles_win_start,
                );
                Task::none()
            }
            Message::ConnsScrolled(y, h) => {
                self.conns_scroll_y = y.max(0.0);
                if h > 60.0 {
                    self.conns_view_h = h;
                }
                let row_h = self.conn_row_h();
                update_virtual_window(
                    self.conns_scroll_y,
                    self.conns_view_h,
                    row_h,
                    &mut self.conns_win_start,
                );
                Task::none()
            }
            Message::LogsScrolled(y, h) => {
                self.logs_scroll_y = y.max(0.0);
                if h > 60.0 {
                    self.logs_view_h = h;
                }
                let line_h = self.log_line_h();
                update_virtual_window(
                    self.logs_scroll_y,
                    self.logs_view_h,
                    line_h,
                    &mut self.logs_win_start,
                );
                Task::none()
            }
            Message::WheelScrollBoost(extra_dy) => {
                if let Some(modal) = self.active_modal {
                    return if modal == Modal::FirstRunSetup {
                        operation::scroll_by(
                            Id::new(SCROLL_CORES_MODAL_ID),
                            operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                        )
                    } else {
                        Task::none()
                    };
                }
                match self.active_section {
                    NavSection::Profiles => {
                        let total = self.visible_profiles().len();
                        let row_h = self.profile_row_h();
                        let max_y = (total as f32 * row_h - self.profiles_view_h).max(0.0);
                        self.profiles_scroll_y =
                            (self.profiles_scroll_y + extra_dy).clamp(0.0, max_y);
                        update_virtual_window(
                            self.profiles_scroll_y,
                            self.profiles_view_h,
                            row_h,
                            &mut self.profiles_win_start,
                        );
                        operation::scroll_by(
                            Id::new(SCROLL_PROFILES_ID),
                            operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                        )
                    }
                    NavSection::Activity => match self.activity_tab {
                        ActivityTab::Logs => {
                            let total = self.filtered_log_lines.len();
                            let line_h = self.log_line_h();
                            let max_y = (total as f32 * line_h - self.logs_view_h).max(0.0);
                            self.logs_scroll_y =
                                (self.logs_scroll_y + extra_dy).clamp(0.0, max_y);
                            update_virtual_window(
                                self.logs_scroll_y,
                                self.logs_view_h,
                                line_h,
                                &mut self.logs_win_start,
                            );
                            operation::scroll_by(
                                Id::new(SCROLL_LOGS_ID),
                                operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                            )
                        }
                        ActivityTab::Connections => {
                            let total = self.connections.len();
                            let row_h = self.conn_row_h();
                            let max_y = (total as f32 * row_h - self.conns_view_h).max(0.0);
                            self.conns_scroll_y =
                                (self.conns_scroll_y + extra_dy).clamp(0.0, max_y);
                            update_virtual_window(
                                self.conns_scroll_y,
                                self.conns_view_h,
                                row_h,
                                &mut self.conns_win_start,
                            );
                            operation::scroll_by(
                                Id::new(SCROLL_CONNS_ID),
                                operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                            )
                        }
                        ActivityTab::Diagnostics => operation::scroll_by(
                            Id::new(SCROLL_DIAG_ID),
                            operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                        ),
                        ActivityTab::RuntimeStats => operation::scroll_by(
                            Id::new(SCROLL_STATS_ID),
                            operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                        ),
                    },
                    NavSection::Proxy => operation::scroll_by(
                        Id::new(SCROLL_PROXY_ID),
                        operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                    ),
                    NavSection::Settings => {
                        let scroll_id = match self.settings_tab {
                            SettingsTab::General => SCROLL_SETTINGS_GENERAL_ID,
                            SettingsTab::CoreEngine => SCROLL_SETTINGS_CORE_ID,
                        };
                        operation::scroll_by(
                            Id::new(scroll_id),
                            operation::AbsoluteOffset { x: 0.0, y: extra_dy },
                        )
                    }
                    _ => Task::none(),
                }
            }
            Message::ClosePopups => {
                self.context_menu = None;
                self.group_menu = None;
                Task::none()
            }
            Message::CloseModal => {
                if self.active_modal == Some(Modal::FirstRunSetup) {
                    self.state.settings.setup_completed = true;
                    self.save_state();
                }
                self.qr_modal_matrix = None;
                self.qr_modal_payload.clear();
                self.qr_modal_title.clear();
                self.qr_modal_error = None;
                self.profile_editor = None;
                self.editor_error = None;
                self.active_modal = None;
                Task::none()
            }
            Message::SetGraphWindow(w) => {
                self.graph_window = w;
                Task::none()
            }
            Message::GroupTabLeftClick(g) => {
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
                        self.group_menu = Some((g, load_cursor_pos()));
                    }
                } else {
                    self.group_menu = None;
                    self.editing_sub_idx = None;
                    self.selected_group = g;
                    self.selected_profile_ids.clear();
                    self.profiles_scroll_y = 0.0;
                    self.profiles_win_start = 0;
                    return operation::snap_to(
                        Id::new(SCROLL_PROFILES_ID),
                        operation::RelativeOffset::START,
                    );
                }
                Task::none()
            }
            Message::GroupTabRightClick(g) | Message::OpenGroupMenu(g) => {
                self.context_menu = None;
                self.selected_group = g.clone();
                self.group_menu = Some((g, load_cursor_pos()));
                Task::none()
            }
            Message::EditGroupFromMenu(idx) => {
                self.context_menu = None;
                self.group_menu = None;
                if let Some(sub) = self.state.subscriptions.get(idx) {
                    self.editing_sub_idx = Some(idx);
                    self.edit_sub_name = sub.name.clone();
                    self.edit_sub_url = sub.url.clone();
                    self.edit_sub_header = sub.header.clone();
                    self.active_section = NavSection::Profiles;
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
                self.profiles_scroll_y = 0.0;
                self.profiles_win_start = 0;
                operation::snap_to(
                    Id::new(SCROLL_PROFILES_ID),
                    operation::RelativeOffset::START,
                )
            }
            Message::ToggleAddDrawer => {
                self.context_menu = None;
                self.group_menu = None;
                self.show_add_drawer = !self.show_add_drawer;
                if self.show_add_drawer {
                    self.active_section = NavSection::Profiles;
                }
                Task::none()
            }
            Message::UnifiedAddInputChanged(v) => {
                self.unified_add_input = v;
                Task::none()
            }
            Message::UnifiedGroupInputChanged(v) => {
                self.unified_group_input = v;
                Task::none()
            }
            Message::SubHeaderChanged(v) => {
                self.sub_header_input = v;
                Task::none()
            }
            Message::SubmitUnifiedAdd => {
                let raw = self.unified_add_input.trim().to_string();
                let grp_in = self.unified_group_input.trim().to_string();
                let hdr = self.sub_header_input.clone();

                // Case 1: Subscription URL (`http://` or `https://`) -> add new sub group & fetch!
                if is_http_subscription_url(&raw) {
                    self.unified_add_input.clear();
                    self.unified_group_input.clear();
                    let name_opt = if grp_in.is_empty() { None } else { Some(grp_in) };
                    return self.add_and_fetch_subscription(name_opt, raw, hdr, true);
                }

                // Case 2: Blank input + non-empty group name -> create a new local group!
                if raw.is_empty() {
                    if !grp_in.is_empty() {
                        self.unified_group_input.clear();
                        return self.add_and_fetch_subscription(
                            Some(grp_in),
                            String::new(),
                            hdr,
                            false,
                        );
                    }
                    self.status_note = "Paste a config link, sing-box JSON, or subscription URL".into();
                    return Task::none();
                }

                // Case 3: Share link(s) / Base64 / sing-box JSON -> add into chosen or active group!
                let target_group = if grp_in.is_empty() {
                    self.selected_group.clone()
                } else {
                    grp_in
                };
                if self.import_text_into_group(&raw, &target_group) > 0 {
                    self.unified_add_input.clear();
                    self.unified_group_input.clear();
                    self.active_section = NavSection::Profiles;
                }
                Task::none()
            }
            Message::RowLeftClick(id) => {
                self.context_menu = None;
                self.group_menu = None;
                if CTRL_HELD.load(Ordering::Relaxed) {
                    if self.selected_profile_ids.contains(&id) {
                        if self.selected_profile_ids.len() > 1 {
                            self.selected_profile_ids.remove(&id);
                            if self.state.selected_profile_id == Some(id) {
                                self.state.selected_profile_id =
                                    self.selected_profile_ids.iter().next().copied();
                            }
                        }
                    } else {
                        self.selected_profile_ids.insert(id);
                        self.state.selected_profile_id = Some(id);
                    }
                } else {
                    self.select_single_profile(id);
                }
                self.save_state();
                Task::none()
            }
            Message::RowDoubleClick(id) => {
                self.context_menu = None;
                self.group_menu = None;
                self.select_single_profile(id);
                self.save_state();
                self.start_selected()
            }
            Message::RowRightClick(id) | Message::OpenRowMenu(id) => {
                self.group_menu = None;
                if !self.selected_profile_ids.contains(&id) {
                    self.select_single_profile(id);
                } else {
                    self.state.selected_profile_id = Some(id);
                }
                self.context_menu = Some((id, load_cursor_pos()));
                Task::none()
            }
            Message::SelectAllProfiles => {
                self.context_menu = None;
                self.group_menu = None;
                let ids: Vec<u64> = self.visible_profiles().iter().map(|p| p.id).collect();
                if !ids.is_empty() {
                    let count = ids.len();
                    let first = ids[0];
                    self.selected_profile_ids = ids.into_iter().collect();
                    if self
                        .state
                        .selected_profile_id
                        .map(|sid| !self.selected_profile_ids.contains(&sid))
                        .unwrap_or(true)
                    {
                        self.state.selected_profile_id = Some(first);
                    }
                    self.status_note = format!("Selected all {count} profile(s)");
                }
                Task::none()
            }
            Message::RequestClipboardPaste => {
                self.context_menu = None;
                clipboard::read().map(Message::ClipboardRead)
            }
            Message::ClipboardRead(opt) => {
                if let Some(txt) = opt {
                    let trimmed = txt.trim();
                    if trimmed.is_empty() {
                        self.status_note = "Clipboard is empty".into();
                        return Task::none();
                    }
                    // Smart subscription URL detection on Ctrl+V:
                    // Automatically creates `import_sub` (editable inline right in Profiles, NO popup window!)
                    if is_http_subscription_url(trimmed) {
                        let hdr = self.sub_header_input.clone();
                        return self.add_and_fetch_subscription(
                            None,
                            trimmed.to_string(),
                            hdr,
                            true,
                        );
                    }
                    let grp = self.selected_group.clone();
                    let added = self.import_text_into_group(trimmed, &grp);
                    if added > 0 {
                        self.active_section = NavSection::Profiles;
                    }
                } else {
                    self.status_note = "Clipboard has no text".into();
                }
                Task::none()
            }
            Message::EncBundlePasswordChanged(pw) => {
                self.enc_bundle_password_input = pw;
                self.enc_bundle_error = None;
                Task::none()
            }
            Message::CancelEncBundlePrompt => {
                self.pending_enc_bundle = None;
                self.enc_bundle_password_input.clear();
                self.enc_bundle_busy = false;
                self.enc_bundle_error = None;
                Task::none()
            }
            Message::SubmitEncBundlePassword => {
                if self.enc_bundle_busy {
                    return Task::none();
                }
                let Some((uri, grp)) = self.pending_enc_bundle.clone() else {
                    return Task::none();
                };
                let pw = self.enc_bundle_password_input.clone();
                if pw.is_empty() {
                    self.enc_bundle_error = Some("Enter the bundle password first".into());
                    return Task::none();
                }
                self.enc_bundle_busy = true;
                self.enc_bundle_error = None;
                self.status_note = "Decrypting SlipNet bundle (PBKDF2-SHA256)...".into();
                Task::perform(
                    async move {
                        let res = tokio::task::spawn_blocking(move || {
                            decrypt_slipnet_bundle(&uri, &pw).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("decryption task failed: {e}")));
                        (grp, res)
                    },
                    |(grp, res)| Message::EncBundleDecrypted(grp, res),
                )
            }
            Message::EncBundleDecrypted(grp, res) => {
                self.enc_bundle_busy = false;
                match res {
                    Ok(plain) => {
                        self.pending_enc_bundle = None;
                        self.enc_bundle_password_input.clear();
                        self.enc_bundle_error = None;
                        let added = self.import_text_into_group(&plain, &grp);
                        if added > 0 {
                            self.active_section = NavSection::Profiles;
                        }
                    }
                    Err(err) => {
                        self.enc_bundle_error = Some(err.clone());
                        self.status_note = format!("Bundle decryption failed: {err}");
                        self.runtime
                            .push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_note));
                    }
                }
                Task::none()
            }
            Message::CopyProfileLink(id) => {
                self.context_menu = None;
                if self.selected_profile_ids.len() > 1 && self.selected_profile_ids.contains(&id) {
                    let links: Vec<String> = self
                        .state
                        .profiles
                        .iter()
                        .filter(|p| self.selected_profile_ids.contains(&p.id))
                        .map(|p| p.raw.clone())
                        .collect();
                    if !links.is_empty() {
                        let n = links.len();
                        self.status_note = format!("Copied {n} profile link(s) to clipboard");
                        return clipboard::write(links.join("\n"));
                    }
                }
                if let Some(p) = self.state.profiles.iter().find(|x| x.id == id) {
                    let raw = p.raw.clone();
                    self.status_note = format!("Copied '{}' to clipboard", p.name);
                    return clipboard::write(raw);
                }
                Task::none()
            }
            Message::OpenAddDncModal => {
                self.context_menu = None;
                self.group_menu = None;
                let ed = ProfileEditor::new_dnc(&self.selected_group);
                self.editor_raw_content = text_editor::Content::with_text("");
                self.editor_tor_bridges_content = text_editor::Content::with_text("");
                self.editor_tab = EditorTab::Fields;
                self.editor_error = None;
                self.profile_editor = Some(ed);
                self.active_modal = Some(Modal::EditProfile);
                Task::none()
            }
            Message::OpenEditProfile(pid) => {
                self.context_menu = None;
                self.group_menu = None;
                if let Some(p) = self.state.profiles.iter().find(|x| x.id == pid) {
                    let ed = ProfileEditor::from_profile(p);
                    let start_tab = if ed.protocol == EditorProtocol::CustomJson {
                        EditorTab::Raw
                    } else {
                        EditorTab::Fields
                    };
                    self.editor_raw_content = text_editor::Content::with_text(&p.raw);
                    self.editor_tor_bridges_content = text_editor::Content::with_text(&ed.tor_bridges);
                    self.editor_tab = start_tab;
                    self.editor_error = None;
                    self.profile_editor = Some(ed);
                    self.active_modal = Some(Modal::EditProfile);
                }
                Task::none()
            }
            Message::EditProfileTab(tab) => {
                if tab == EditorTab::Raw && self.editor_tab == EditorTab::Fields {
                    if let Some(ref mut ed) = self.profile_editor {
                        if ed.protocol == EditorProtocol::Tor {
                            ed.tor_bridges = self.editor_tor_bridges_content.text();
                        }
                        if let Ok((raw, _, _, _)) = ed.build_raw() {
                            self.editor_raw_content = text_editor::Content::with_text(&raw);
                        }
                    }
                }
                self.editor_tab = tab;
                self.editor_error = None;
                Task::none()
            }
            Message::EditProfileField(field, val) => {
                if let Some(ref mut ed) = self.profile_editor {
                    match field {
                        EditorField::Name => ed.name = val,
                        EditorField::Group => ed.group = val,
                        EditorField::Address => ed.address = val,
                        EditorField::Port => ed.port = val,
                        EditorField::Uuid => ed.uuid = val,
                        EditorField::Password => ed.password = val,
                        EditorField::Username => ed.username = val,
                        EditorField::Flow => ed.flow = val,
                        EditorField::Method => ed.method = val,
                        EditorField::AlterId => ed.alter_id = val,
                        EditorField::Network => ed.network = val,
                        EditorField::Host => ed.host = val,
                        EditorField::Path => ed.path = val,
                        EditorField::Security => ed.security = val,
                        EditorField::Sni => ed.sni = val,
                        EditorField::Alpn => ed.alpn = val,
                        EditorField::Fingerprint => ed.fingerprint = val,
                        EditorField::PublicKey => ed.public_key = val,
                        EditorField::ShortId => ed.short_id = val,
                        EditorField::PrivateKey => ed.private_key = val,
                        EditorField::PreSharedKey => ed.pre_shared_key = val,
                        EditorField::LocalAddress => ed.local_address = val,
                        EditorField::Reserved => ed.reserved = val,
                        EditorField::Mtu => ed.mtu = val,
                        EditorField::Keepalive => ed.keepalive = val,
                        EditorField::ObfsPassword => ed.obfs_password = val,
                        EditorField::UpMbps => ed.up_mbps = val,
                        EditorField::DownMbps => ed.down_mbps = val,
                        EditorField::Resolvers => ed.resolvers = val,
                        EditorField::Doh => ed.doh = val,
                        EditorField::Dot => ed.dot = val,
                        EditorField::ClientIdSize => ed.client_id_size = val,
                        EditorField::Backend => ed.backend = val,
                        EditorField::DncDirect => ed.dnc_direct = val,
                        EditorField::DncTcpResolver => ed.dnc_tcp_resolver = val,
                        EditorField::DncCarrier => ed.dnc_carrier = val,
                        EditorField::DncScan => ed.dnc_scan = val,
                        EditorField::DncPps => ed.dnc_pps = val,
                        EditorField::DncCache => ed.dnc_cache = val,
                    }
                }
                self.editor_error = None;
                Task::none()
            }
            Message::EditProfileBool(field, val) => {
                if let Some(ref mut ed) = self.profile_editor {
                    match field {
                        EditorBoolField::AllowInsecure => ed.allow_insecure = val,
                        EditorBoolField::Noiz => ed.noiz = val,
                        EditorBoolField::DncStealth => ed.dnc_stealth = val,
                        EditorBoolField::DncFullTag => ed.dnc_full_tag = val,
                        EditorBoolField::DncHunt => ed.dnc_hunt = val,
                    }
                }
                self.editor_error = None;
                Task::none()
            }
            Message::EditProfileTorBridges(action) => {
                self.editor_tor_bridges_content.perform(action);
                if let Some(ref mut ed) = self.profile_editor {
                    ed.tor_bridges = self.editor_tor_bridges_content.text();
                }
                self.editor_error = None;
                Task::none()
            }
            Message::EditProfileRawAction(action) => {
                self.editor_raw_content.perform(action);
                self.editor_error = None;
                Task::none()
            }
            Message::EditProfileSyncRaw => {
                if let Some(ref mut ed) = self.profile_editor {
                    if ed.protocol == EditorProtocol::Tor {
                        ed.tor_bridges = self.editor_tor_bridges_content.text();
                    }
                    match ed.build_raw() {
                        Ok((raw, _, _, _)) => {
                            self.editor_raw_content = text_editor::Content::with_text(&raw);
                            self.editor_error = None;
                        }
                        Err(e) => {
                            self.editor_error = Some(format!("{e:#}"));
                        }
                    }
                }
                Task::none()
            }
            Message::EditProfileConvertJson => {
                if let Some(ref mut ed) = self.profile_editor {
                    if ed.protocol == EditorProtocol::Tor {
                        ed.tor_bridges = self.editor_tor_bridges_content.text();
                    }
                    match ed.to_singbox_json_pretty() {
                        Ok(json_str) => {
                            self.editor_raw_content = text_editor::Content::with_text(&json_str);
                            self.editor_tab = EditorTab::Raw;
                            self.editor_error = None;
                        }
                        Err(e) => {
                            self.editor_error = Some(format!("{e:#}"));
                        }
                    }
                }
                Task::none()
            }
            Message::SaveEditProfile(reconnect) => {
                let Some(mut ed) = self.profile_editor.clone() else {
                    return Task::none();
                };
                if ed.protocol == EditorProtocol::Tor {
                    ed.tor_bridges = self.editor_tor_bridges_content.text();
                }
                let is_new = ed.profile_id == 0;
                let mut target_pid = ed.profile_id;
                let grp = if ed.group.trim().is_empty() {
                    self.selected_group.clone()
                } else {
                    ed.group.trim().to_string()
                };

                let res: anyhow::Result<String> = if self.editor_tab == EditorTab::Raw {
                    let raw_text = self.editor_raw_content.text();
                    let alloc_id = if is_new { self.state.next_id } else { target_pid };
                    match parse_profile_input(&raw_text, &grp, alloc_id) {
                        Ok(mut parsed) => {
                            if !ed.name.trim().is_empty() {
                                parsed.name = ed.name.trim().to_string();
                            }
                            let saved_name = parsed.name.clone();
                            if is_new {
                                self.state.next_id += 1;
                                target_pid = parsed.id;
                                self.state.profiles.push(parsed);
                                self.state.selected_profile_id = Some(target_pid);
                                self.selected_profile_ids.clear();
                                self.selected_profile_ids.insert(target_pid);
                            } else if let Some(p) =
                                self.state.profiles.iter_mut().find(|x| x.id == target_pid)
                            {
                                p.name = parsed.name;
                                p.group = grp.clone();
                                p.protocol = parsed.protocol;
                                p.address = parsed.address;
                                p.port = parsed.port;
                                p.raw = parsed.raw;
                            }
                            Ok(saved_name)
                        }
                        Err(e) => Err(e),
                    }
                } else if is_new {
                    match ed.build_raw() {
                        Ok((raw, proto, addr, port)) => {
                            let new_id = self.state.next_id;
                            self.state.next_id += 1;
                            let saved_name = if ed.name.trim().is_empty() {
                                format!("{addr}:{port}")
                            } else {
                                ed.name.trim().to_string()
                            };
                            let prof = Profile {
                                id: new_id,
                                name: saved_name.clone(),
                                group: grp.clone(),
                                protocol: proto,
                                address: addr,
                                port,
                                raw,
                                latency_ms: None,
                                test_result: None,
                                tx_bytes: 0,
                                rx_bytes: 0,
                                exit_ip: None,
                                exit_location: None,
                                unlocks: Vec::new(),
                                speed_mbps: None,
                            };
                            target_pid = new_id;
                            self.state.profiles.push(prof);
                            self.state.selected_profile_id = Some(new_id);
                            self.selected_profile_ids.clear();
                            self.selected_profile_ids.insert(new_id);
                            Ok(saved_name)
                        }
                        Err(e) => Err(e),
                    }
                } else if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == target_pid) {
                    ed.apply_to_profile(p).map(|()| p.name.clone())
                } else {
                    Err(anyhow::anyhow!("profile no longer exists"))
                };

                match res {
                    Ok(saved_name) => {
                        if !grp.is_empty() {
                            self.selected_group = grp;
                        }
                        self.profile_editor = None;
                        self.editor_error = None;
                        self.active_modal = None;
                        self.active_section = NavSection::Profiles;
                        self.status_note = if is_new {
                            format!("Added DNC profile '{saved_name}'")
                        } else {
                            format!("Saved profile '{saved_name}'")
                        };
                        self.runtime
                            .push_log(LogLevelTag::Info, format!("[gui] {}", self.status_note));
                        self.save_state();
                        if reconnect {
                            return self.update(Message::ConnectProfile(target_pid));
                        }
                    }
                    Err(e) => {
                        self.editor_error = Some(format!("{e:#}"));
                    }
                }
                Task::none()
            }
            Message::BrowseImportFile => {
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
                    if n > 0 {
                        self.active_section = NavSection::Profiles;
                    }
                }
                Task::none()
            }
            Message::ShowProfileQr(id) => {
                self.context_menu = None;
                let Some(p) = self.state.profiles.iter().find(|x| x.id == id).cloned() else {
                    return Task::none();
                };
                self.open_qr_modal(format!("{} [{}]", p.name, p.protocol), p.raw);
                Task::none()
            }
            Message::ShowSubscriptionQr(idx) => {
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
                    Ok(items) if items.is_empty() => {}
                    Ok(items) => {
                        let joined = items.join("\n");
                        let grp = self.selected_group.clone();
                        let added = self.import_text_into_group(&joined, &grp);
                        if added > 0 {
                            self.status_note =
                                format!("Imported {added} profile(s) from QR code into '{grp}'");
                            self.runtime
                                .push_log(LogLevelTag::Info, format!("[qr] {}", self.status_note));
                            self.active_section = NavSection::Profiles;
                        } else if let Some(sub_url) = items
                            .iter()
                            .find(|s| is_http_subscription_url(s))
                            .cloned()
                        {
                            let hdr = self.sub_header_input.clone();
                            return self.add_and_fetch_subscription(None, sub_url, hdr, true);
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
                        if also_update && is_http_subscription_url(&new_url) {
                            return self.update(Message::UpdateSubscription(idx));
                        }
                    }
                }
                Task::none()
            }
            Message::UpdateSubscription(idx) => {
                self.group_menu = None;
                let Some(sub) = self.state.subscriptions.get(idx).cloned() else {
                    return Task::none();
                };
                if !is_http_subscription_url(&sub.url) {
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
                let mut tasks = Vec::new();
                for idx in 0..self.state.subscriptions.len() {
                    let sub = self.state.subscriptions[idx].clone();
                    if is_http_subscription_url(&sub.url) {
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
                                self.select_single_profile(first_id);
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
                    self.selected_profile_ids.clear();
                    self.save_state();
                }
                Task::none()
            }
            Message::DeleteCurrentGroup => {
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
                self.selected_profile_ids.clear();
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
                self.context_menu = None;
                self.select_single_profile(id);
                self.save_state();
                self.start_selected()
            }
            Message::StopCore => {
                self.context_menu = None;
                self.stop_active();
                Task::none()
            }
            Message::RestartCore => {
                self.context_menu = None;
                self.start_selected()
            }
            Message::ToggleConnect => {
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
                if self.selected_profile_ids.len() > 1 && self.selected_profile_ids.contains(&id) {
                    let removed = self.selected_profile_ids.len();
                    let to_del = self.selected_profile_ids.clone();
                    self.state.profiles.retain(|p| !to_del.contains(&p.id));
                    self.selected_profile_ids.clear();
                    self.status_note = format!("Deleted {removed} selected profile(s)");
                } else {
                    self.state.profiles.retain(|p| p.id != id);
                    self.selected_profile_ids.remove(&id);
                }
                if self
                    .state
                    .selected_profile_id
                    .map(|sid| !self.state.profiles.iter().any(|p| p.id == sid))
                    .unwrap_or(true)
                {
                    let next_id = self
                        .visible_profiles()
                        .first()
                        .map(|p| p.id)
                        .or_else(|| self.state.profiles.first().map(|p| p.id));
                    self.state.selected_profile_id = next_id;
                    if let Some(nid) = next_id {
                        self.selected_profile_ids.insert(nid);
                    }
                }
                self.save_state();
                Task::none()
            }
            Message::DeleteSelectedProfile => {
                if self.selected_profile_ids.len() > 1 {
                    let first = *self.selected_profile_ids.iter().next().unwrap();
                    return self.update(Message::DeleteProfile(first));
                }
                if let Some(id) = self.state.selected_profile_id {
                    return self.update(Message::DeleteProfile(id));
                }
                Task::none()
            }
            // Tests triggered from Profiles keep results right on the profile row(s) WITHOUT switching tabs!
            Message::RunDiagnosticOnProfile(id, kind) => {
                self.context_menu = None;
                if self.selected_profile_ids.len() > 1
                    && self.selected_profile_ids.contains(&id)
                    && !matches!(kind, DiagnosticKind::Info | DiagnosticKind::GeoShieldCheck)
                {
                    let targets: Vec<Profile> = self
                        .state
                        .profiles
                        .iter()
                        .filter(|p| self.selected_profile_ids.contains(&p.id))
                        .cloned()
                        .collect();
                    if !targets.is_empty() {
                        let rcore_path = self.state.settings.rcore_path.clone();
                        let diag_url = self.state.settings.diag_url.clone();
                        let ws_url = self.state.settings.ws_url.clone();
                        let count = self.state.settings.diag_count.clamp(1, 50);
                        let timeout_s = self.state.settings.diag_timeout.clamp(2, 30);
                        self.status_note =
                            format!("Running {} on {} selected node(s)...", kind.label(), targets.len());
                        let mut tasks = Vec::with_capacity(targets.len());
                        for prof in targets {
                            self.testing_ids.insert(prof.id);
                            tasks.push(Task::perform(
                                run_rcore_diagnostic(
                                    rcore_path.clone(),
                                    prof,
                                    kind,
                                    diag_url.clone(),
                                    ws_url.clone(),
                                    count,
                                    timeout_s,
                                ),
                                |(pid, _, badge, ms, log)| Message::ProbeFinished(pid, ms, badge, log),
                            ));
                        }
                        return Task::batch(tasks);
                    }
                }
                let Some(prof) = self.state.profiles.iter().find(|p| p.id == id).cloned() else {
                    return Task::none();
                };
                // Info shows details in Activity -> Diagnostics; all latency/WS/loss tests stay on Profiles!
                let switch = matches!(kind, DiagnosticKind::Info | DiagnosticKind::GeoShieldCheck);
                self.spawn_diagnostic(prof, kind, switch)
            }
            // Custom tests triggered from Activity -> Diagnostics (or Proxy Leak Audit) display right there!
            Message::RunDiagnosticInActivity(kind) => {
                self.context_menu = None;
                let Some(prof) = self.selected_profile().cloned() else {
                    self.status_note = "Select a server first to run diagnostics".into();
                    return Task::none();
                };
                self.spawn_diagnostic(prof, kind, true)
            }
            Message::DiagnosticFinished(id, kind, badge, ms, out) => {
                self.testing_ids.remove(&id);
                self.diag_busy = false;
                self.set_diag_output(out);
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
                let count = self.state.settings.diag_count.clamp(1, 50);
                let timeout_s = self.state.settings.diag_timeout.clamp(2, 30);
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
                                count,
                                timeout_s,
                            ),
                            |(pid, _, badge, ms, log)| Message::ProbeFinished(pid, ms, badge, log),
                        ));
                    }
                }
                Task::batch(tasks)
            }
            Message::ClearGroupTestResults => {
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
                        "[geoshield] Built-in GeoShield requires the `rcore` core engine (switch Core in Settings)",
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
                            return "rcore binary not found (download rcore in Settings)".into();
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
                self.state.settings.allow_lan = v;
                self.save_state();
                Task::none()
            }
            Message::LogLevelSelected(lvl) => {
                self.state.settings.log_level = lvl;
                self.save_state();
                self.rebuild_log_lines();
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
            Message::DiagCountChanged(v) => {
                self.diag_count_input = v.clone();
                if let Ok(n) = v.trim().parse::<u32>() {
                    if (1..=50).contains(&n) {
                        self.state.settings.diag_count = n;
                        self.save_state();
                    }
                }
                Task::none()
            }
            Message::DiagTimeoutChanged(v) => {
                self.diag_timeout_input = v.clone();
                if let Ok(t) = v.trim().parse::<u32>() {
                    if (2..=30).contains(&t) {
                        self.state.settings.diag_timeout = t;
                        self.save_state();
                    }
                }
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
                if let Some(id) = self.main_window_id {
                    return self.apply_fx_task(id);
                }
                Task::none()
            }
            Message::FontSizeChanged(val) => {
                let snapped = ((val * 2.0).round() * 0.5).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
                self.state.settings.font_size = snapped;
                self.save_state();
                let profile_h = self.profile_row_h();
                let log_h = self.log_line_h();
                let conn_h = self.conn_row_h();
                update_virtual_window(
                    self.profiles_scroll_y,
                    self.profiles_view_h,
                    profile_h,
                    &mut self.profiles_win_start,
                );
                update_virtual_window(
                    self.logs_scroll_y,
                    self.logs_view_h,
                    log_h,
                    &mut self.logs_win_start,
                );
                update_virtual_window(
                    self.conns_scroll_y,
                    self.conns_view_h,
                    conn_h,
                    &mut self.conns_win_start,
                );
                Task::none()
            }
            Message::WindowOpacityChanged(val) => {
                let clamped = val.clamp(0.45, 1.0);
                self.state.settings.window_opacity = clamped;
                self.save_state();
                if let Some(id) = self.main_window_id {
                    return self.apply_fx_task(id);
                }
                Task::none()
            }
            Message::ToggleWindowBlur(enabled) => {
                self.state.settings.window_blur = enabled;
                self.fx_logged = false;
                self.save_state();
                if let Some(id) = self.main_window_id {
                    return self.apply_fx_task(id);
                }
                Task::none()
            }
            Message::LogFilterChanged(f) => {
                self.log_filter = f;
                self.logs_scroll_y = 0.0;
                self.logs_win_start = 0;
                self.rebuild_log_lines();
                operation::snap_to(Id::new(SCROLL_LOGS_ID), operation::RelativeOffset::START)
            }
            Message::CopyLogs => {
                let text_to_copy = self.filtered_log_lines.join("\n");
                if !text_to_copy.is_empty() {
                    self.status_note = "Copied logs to clipboard".into();
                    return clipboard::write(text_to_copy);
                }
                Task::none()
            }
            Message::ClearLogs => {
                self.runtime.clear_logs();
                self.log_snapshot.clear();
                self.filtered_log_lines.clear();
                self.last_parsed_log_text = None;
                self.logs_scroll_y = 0.0;
                self.logs_win_start = 0;
                self.rebuild_log_lines();
                operation::snap_to(Id::new(SCROLL_LOGS_ID), operation::RelativeOffset::START)
            }
            Message::ConnFilterChanged(v) => {
                self.conn_filter = v;
                self.conns_scroll_y = 0.0;
                self.conns_win_start = 0;
                operation::snap_to(Id::new(SCROLL_CONNS_ID), operation::RelativeOffset::START)
            }
            Message::FilterByApp(app) => {
                if self.conn_filter.eq_ignore_ascii_case(&app) {
                    self.conn_filter.clear();
                } else {
                    self.conn_filter = app;
                }
                self.conns_scroll_y = 0.0;
                self.conns_win_start = 0;
                operation::snap_to(Id::new(SCROLL_CONNS_ID), operation::RelativeOffset::START)
            }
            Message::ClearConnections => {
                self.connections.clear();
                self.conns_scroll_y = 0.0;
                self.conns_win_start = 0;
                operation::snap_to(Id::new(SCROLL_CONNS_ID), operation::RelativeOffset::START)
            }
            Message::CheckExitAndUnlocks => {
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
            Message::CopyDiag => {
                if !self.diag_output.is_empty() {
                    self.status_note = "Copied diagnostics output to clipboard".into();
                    return clipboard::write(self.diag_output.clone());
                }
                Task::none()
            }
            Message::ClearDiag => {
                self.set_diag_output(String::new());
                Task::none()
            }
            Message::GlobalShortcut(act) => match act {
                GlobalKeyAction::Section(sec) => self.update(Message::SelectSection(sec)),
                GlobalKeyAction::SelectAll => {
                    if self.active_modal.is_none() && self.active_section == NavSection::Profiles {
                        return self.update(Message::SelectAllProfiles);
                    }
                    Task::none()
                }
                GlobalKeyAction::CopySelected => {
                    if self.active_modal.is_none() && self.active_section == NavSection::Profiles {
                        let links: Vec<String> = if !self.selected_profile_ids.is_empty() {
                            self.state
                                .profiles
                                .iter()
                                .filter(|p| self.selected_profile_ids.contains(&p.id))
                                .map(|p| p.raw.clone())
                                .collect()
                        } else if let Some(p) = self.selected_profile() {
                            vec![p.raw.clone()]
                        } else {
                            Vec::new()
                        };
                        if !links.is_empty() {
                            let n = links.len();
                            self.status_note =
                                format!("Copied {n} selected profile(s) to clipboard");
                            return clipboard::write(links.join("\n"));
                        }
                    } else if self.active_modal.is_none()
                        && self.active_section == NavSection::Activity
                    {
                        if self.activity_tab == ActivityTab::Logs {
                            return self.update(Message::CopyLogs);
                        } else if self.activity_tab == ActivityTab::Diagnostics {
                            return self.update(Message::CopyDiag);
                        }
                    }
                    Task::none()
                }
                GlobalKeyAction::Escape => {
                    self.context_menu = None;
                    self.group_menu = None;
                    if self.editing_sub_idx.is_some() {
                        self.editing_sub_idx = None;
                    } else if self.show_add_drawer {
                        self.show_add_drawer = false;
                    } else if self.active_modal.is_some()
                        && self.active_modal != Some(Modal::FirstRunSetup)
                    {
                        self.active_modal = None;
                    }
                    Task::none()
                }
                GlobalKeyAction::EditSelected => {
                    if self.active_modal.is_none() {
                        if let Some(pid) = self.state.selected_profile_id {
                            return self.update(Message::OpenEditProfile(pid));
                        }
                    }
                    Task::none()
                }
                GlobalKeyAction::Paste => {
                    if self.active_modal == Some(Modal::EditProfile) {
                        return Task::none();
                    }
                    self.update(Message::RequestClipboardPaste)
                }
                GlobalKeyAction::OpenFile => self.update(Message::BrowseImportFile),
                GlobalKeyAction::ToggleAdd => self.update(Message::ToggleAddDrawer),
                GlobalKeyAction::UpdateSub => self.update(Message::UpdateCurrentGroupSub),
                GlobalKeyAction::TestGroupDelay => {
                    self.update(Message::TestGroup(DiagnosticKind::RealDelay))
                }
                GlobalKeyAction::ClearGroupTests => self.update(Message::ClearGroupTestResults),
                GlobalKeyAction::TestCurrentDelay => {
                    if let Some(pid) = self.state.selected_profile_id {
                        let stay = self.active_section == NavSection::Profiles;
                        if stay {
                            return self.update(Message::RunDiagnosticOnProfile(
                                pid,
                                DiagnosticKind::RealDelay,
                            ));
                        }
                    }
                    self.update(Message::RunDiagnosticInActivity(DiagnosticKind::RealDelay))
                }
                GlobalKeyAction::TestCurrentWs => {
                    if let Some(pid) = self.state.selected_profile_id {
                        let stay = self.active_section == NavSection::Profiles;
                        if stay {
                            return self
                                .update(Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Ws));
                        }
                    }
                    self.update(Message::RunDiagnosticInActivity(DiagnosticKind::Ws))
                }
                GlobalKeyAction::ConnectSelected => {
                    if self.active_modal.is_none() {
                        return self.start_selected();
                    }
                    Task::none()
                }
                GlobalKeyAction::DeleteSelected => {
                    if self.active_modal.is_none() && self.active_section == NavSection::Profiles {
                        return self.update(Message::DeleteSelectedProfile);
                    }
                    Task::none()
                }
            },
        }
    }

    // =========================================================================
    // Usque-Style Shell View: Left Navigation Rail + Main Content Canvas
    // =========================================================================

    fn view(&self, _id: window::Id) -> Element<'_, Message> {
        let opacity = self.state.settings.window_opacity;

        let main_content: Element<'_, Message> = match self.active_section {
            NavSection::Home => self.view_home_section(),
            NavSection::Profiles => self.view_profiles_section(),
            NavSection::Activity => self.view_activity_section(),
            NavSection::Proxy => self.view_proxy_section(),
            NavSection::Settings => self.view_settings_section(),
        };

        let workspace = container(
            row![
                self.view_nav_rail(),
                rule::vertical(1),
                container(main_content)
                    .padding(Padding {
                        top: 18.0,
                        right: 20.0,
                        bottom: 16.0,
                        left: 20.0,
                    })
                    .width(Length::Fill)
                    .height(Length::Fill),
            ]
            .spacing(0),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |t| theme::app_surface(t, opacity));

        let mut layers = stack![workspace];

        if let Some((pid, pos)) = self.context_menu {
            layers = layers.push(self.view_context_menu_overlay(pid, pos));
        }
        if let Some((ref grp, pos)) = self.group_menu {
            layers = layers.push(self.view_group_menu_overlay(grp, pos));
        }
        if let Some(modal) = self.active_modal {
            layers = layers.push(self.view_modal_overlay(modal));
        }

        layers.into()
    }

    fn view_nav_rail(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();

        let brand_header = container(
            column![
                row![
                    nav_icon(NavGlyph::Brand, theme::accent(light), 22.0),
                    text("●")
                        .size(self.fs(9.0))
                        .color(if running {
                            theme::success(light)
                        } else {
                            theme::text_muted(light)
                        }),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
                text("rcore")
                    .size(self.fs(11.5))
                    .color(theme::text_primary(light)),
            ]
            .spacing(3)
            .align_x(Alignment::Center),
        )
        .padding(Padding {
            top: 12.0,
            bottom: 12.0,
            left: 4.0,
            right: 4.0,
        })
        .width(Length::Fill)
        .center_x(Length::Fill);

        let rail_item = |glyph: NavGlyph, label: &'static str, sec: NavSection| {
            let active = self.active_section == sec;
            let icon_col = if active {
                theme::accent(light)
            } else {
                theme::text_muted(light)
            };
            button(
                column![
                    nav_icon(glyph, icon_col, 19.0),
                    text(label).size(self.fs(11.0)),
                ]
                .spacing(4)
                .width(Length::Fill)
                .align_x(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 4])
            .style(move |t, s| theme::nav_rail_button(t, s, active))
            .on_press(Message::SelectSection(sec))
        };

        let footer_actions = column![
            button(
                container(text("Tray").size(self.fs(10.5)).color(theme::text_muted(light)))
                    .width(Length::Fill)
                    .center_x(Length::Fill),
            )
            .width(Length::Fill)
            .padding([5, 4])
            .style(|t, s| theme::menu_item(t, s, false))
            .on_press(Message::HideToTray),
            button(
                container(text("Exit").size(self.fs(10.5)).color(theme::danger(light)))
                    .width(Length::Fill)
                    .center_x(Length::Fill),
            )
            .width(Length::Fill)
            .padding([5, 4])
            .style(|t, s| theme::menu_item(t, s, true))
            .on_press(Message::ExitApp),
        ]
        .spacing(2);

        container(
            column![
                brand_header,
                rail_item(NavGlyph::Home, "Home", NavSection::Home),
                rail_item(NavGlyph::Profiles, "Profiles", NavSection::Profiles),
                rail_item(NavGlyph::Activity, "Activity", NavSection::Activity),
                rail_item(NavGlyph::Proxy, "Proxy", NavSection::Proxy),
                rail_item(NavGlyph::Settings, "Settings", NavSection::Settings),
                space::vertical(),
                rule::horizontal(1),
                footer_actions,
            ]
            .spacing(6)
            .align_x(Alignment::Center),
        )
        .width(Length::Fixed((84.0 * self.font_scale().max(1.0)).round()))
        .height(Length::Fill)
        .padding([6, 8])
        .style(move |t| theme::rail_surface(t, opacity))
        .into()
    }

    // =========================================================================
    // 1. HOME DASHBOARD (Hero Ring + Compact Quick Controls + Smooth Traffic)
    // =========================================================================

    fn view_home_section(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();
        let s = &self.state.settings;

        let active_prof = self
            .running_profile_id
            .and_then(|rid| self.state.profiles.iter().find(|p| p.id == rid))
            .or_else(|| self.selected_profile());

        let group_label = active_prof
            .map(|p| p.group.as_str())
            .unwrap_or(self.selected_group.as_str());
        let profile_name = active_prof
            .map(|p| p.name.as_str())
            .unwrap_or("No profile selected — paste with Ctrl+V");
        let protocol_label = active_prof
            .map(|p| p.protocol.as_str())
            .unwrap_or("—");

        let location_label = if running {
            self.active_exit_info
                .as_ref()
                .map(|e| e.location.clone())
                .or_else(|| active_prof.and_then(|p| p.exit_location.clone()))
                .or_else(|| active_prof.map(|p| format!("{}:{}", p.address, p.port)))
                .unwrap_or_else(|| "Detecting exit...".into())
        } else {
            active_prof
                .map(|p| format!("{}:{}", p.address, p.port))
                .unwrap_or_else(|| "Add a profile to get started".into())
        };

        let duration_str = if running {
            let secs = self.runtime.uptime_secs();
            format!(
                "{:02}:{:02}:{:02}",
                secs / 3600,
                (secs % 3600) / 60,
                secs % 60
            )
        } else {
            "00:00:00".into()
        };

        let routing_short = match s.routing_mode {
            RoutingMode::RuleBypassIran => "Bypass Iran",
            RoutingMode::RuleBypassLan => "Bypass LAN",
            RoutingMode::Global => "Global",
            RoutingMode::Direct => "Direct",
        };

        let (gs_status, gs_col) = if s.geoshield_enabled && running && s.core == CoreEngine::Rcore {
            ("Active", theme::success(light))
        } else if s.geoshield_enabled {
            ("Armed", theme::accent(light))
        } else {
            ("Off", theme::text_muted(light))
        };

        let status_color = if running {
            theme::success(light)
        } else {
            theme::text_muted(light)
        };

        let ring_btn = button(connection_ring(running, light, self.font_scale()))
            .padding(0)
            .style(theme::transparent_button)
            .on_press(Message::ToggleConnect);

        let metric_col = |label: &'static str, value: String| {
            column![
                text(label).size(self.fs(11.0)).color(theme::text_muted(light)),
                text(value).size(self.fs(14.0)).color(theme::text_primary(light)),
            ]
            .spacing(2)
            .width(Length::FillPortion(1))
        };

        let latency_speed_line = {
            let mut parts = Vec::new();
            if let Some(p) = active_prof {
                if let Some(ms) = p.latency_ms {
                    parts.push(format!("{ms} ms"));
                }
                if let Some(mbps) = p.speed_mbps {
                    parts.push(format!("{mbps:.1} Mbps"));
                }
            }
            if parts.is_empty() {
                if running {
                    format!("Core: {}", s.core.binary_name())
                } else {
                    self.status_note.clone()
                }
            } else {
                parts.join("  •  ")
            }
        };

        let core_chip_col = theme::accent(light);
        let hero_info = column![
            row![
                text(format!("{group_label}  •  {}", truncate_middle(profile_name, 34)))
                    .size(self.fs(12.0))
                    .color(theme::text_muted(light)),
                space::horizontal(),
                button(text("Switch >").size(self.fs(11.5)))
                    .padding([2, 8])
                    .style(theme::link_button)
                    .on_press(Message::SelectSection(NavSection::Profiles)),
            ]
            .align_y(Alignment::Center),
            row![
                text("●").size(self.fs(12.0)).color(status_color),
                text(if running { "Connected" } else { "Disconnected" })
                    .size(self.fs(24.0))
                    .color(theme::text_primary(light)),
            ]
            .spacing(9)
            .align_y(Alignment::Center),
            row![
                text(truncate_middle(&location_label, 30))
                    .size(self.fs(13.5))
                    .color(theme::text_primary(light)),
                container(
                    text(s.core.binary_name().to_uppercase())
                        .size(self.fs(10.0))
                        .color(core_chip_col),
                )
                .padding([2, 8])
                .style(move |_| theme::status_chip(core_chip_col)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            space::vertical().height(Length::Fixed(3.0)),
            row![
                metric_col("Protocol", protocol_label.to_string()),
                metric_col("Routing", routing_short.to_string()),
                metric_col("Duration", duration_str),
            ]
            .spacing(12)
            .width(Length::Fill),
            space::vertical().height(Length::Fixed(3.0)),
            row![
                nav_icon(NavGlyph::Profiles, theme::text_muted(light), 13.0),
                text(latency_speed_line)
                    .size(self.fs(11.5))
                    .color(theme::text_muted(light)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            row![
                nav_icon(NavGlyph::Shield, gs_col, 13.0),
                text("GeoShield")
                    .size(self.fs(11.5))
                    .color(theme::text_muted(light)),
                text(gs_status).size(self.fs(11.5)).color(gs_col),
                if s.geoshield_enabled && s.geoshield_kill_switch {
                    Element::from(text("  •  Kill Switch").size(self.fs(11.0)).color(gs_col))
                } else {
                    Element::from(space::horizontal().width(Length::Fixed(1.0)))
                },
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(7)
        .width(Length::Fill);

        let hero_footer = button(
            row![
                nav_icon(NavGlyph::Details, theme::text_muted(light), 14.0),
                text("Connection details & diagnostics")
                    .size(self.fs(12.0))
                    .color(theme::text_primary(light)),
                space::horizontal(),
                text(if self.active_vpn_apps.is_empty() {
                    "View >".to_string()
                } else {
                    format!("{} app(s) active >", self.active_vpn_apps.len())
                })
                .size(self.fs(11.5))
                .color(theme::text_muted(light)),
            ]
            .spacing(9)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([8, 10])
        .style(theme::card_footer_button)
        .on_press(Message::SelectSection(NavSection::Activity));

        let hero_card = container(
            column![
                row![
                    container(ring_btn)
                        .center_x(Length::Shrink)
                        .center_y(Length::Shrink),
                    hero_info,
                ]
                .spacing(20)
                .align_y(Alignment::Center),
                space::vertical().height(Length::Fixed(4.0)),
                rule::horizontal(1),
                hero_footer,
            ]
            .spacing(8),
        )
        .padding(Padding {
            top: 18.0,
            right: 20.0,
            bottom: 10.0,
            left: 20.0,
        })
        .width(Length::FillPortion(62))
        .height(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        // Right Quick Controls Card — compact 26x26 icon badges + 13px glyphs + sleek 38x21 switches!
        let toggle_row = |glyph: NavGlyph,
                          title: &'static str,
                          subtitle: &'static str,
                          enabled: bool,
                          on_toggle: Message| {
            let ic_col = if enabled {
                theme::accent(light)
            } else {
                theme::text_muted(light)
            };
            row![
                container(nav_icon(glyph, ic_col, 13.0))
                    .center_x(Length::Fixed(26.0))
                    .center_y(Length::Fixed(26.0))
                    .style(move |t| theme::icon_badge(t, enabled)),
                column![
                    text(title).size(self.fs(13.0)).color(theme::text_primary(light)),
                    text(subtitle).size(self.fs(11.0)).color(theme::text_muted(light)),
                ]
                .spacing(1)
                .width(Length::Fill),
                button(pill_switch(enabled, light))
                    .padding(0)
                    .style(theme::transparent_button)
                    .on_press(on_toggle),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
        };

        let host = s.listen_host();
        let mut local_proxies = column![
            row![
                text("Local proxies")
                    .size(self.fs(13.0))
                    .color(theme::text_primary(light)),
                space::horizontal(),
                button(text("Manage proxies >").size(self.fs(11.5)))
                    .padding([2, 6])
                    .style(theme::link_button)
                    .on_press(Message::SelectSection(NavSection::Settings)),
            ]
            .align_y(Alignment::Center),
            row![
                text("HTTP")
                    .width(Length::Fixed(62.0))
                    .size(self.fs(11.5))
                    .color(theme::text_muted(light)),
                text(format!("{host}:{}", s.http_port))
                    .font(Font::MONOSPACE)
                    .size(self.fs(12.0))
                    .color(theme::text_primary(light)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("SOCKS5")
                    .width(Length::Fixed(62.0))
                    .size(self.fs(11.5))
                    .color(theme::text_muted(light)),
                text(format!("{host}:{}", s.socks_port))
                    .font(Font::MONOSPACE)
                    .size(self.fs(12.0))
                    .color(theme::text_primary(light)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(5);

        if s.geoshield_enabled && s.geoshield_bridge_enabled && s.geoshield_bridge_port > 0 {
            local_proxies = local_proxies.push(
                row![
                    text("BRIDGE")
                        .width(Length::Fixed(62.0))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text(format!("127.0.0.1:{}", s.geoshield_bridge_port))
                        .font(Font::MONOSPACE)
                        .size(self.fs(12.0))
                        .color(theme::text_primary(light)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }

        let controls_card = container(
            column![
                toggle_row(
                    NavGlyph::Tun,
                    "TUN",
                    "Captures traffic from apps on this device",
                    s.system_tun,
                    Message::ToggleTun(!s.system_tun),
                ),
                toggle_row(
                    NavGlyph::SysProxy,
                    "System proxy",
                    "Routes OS apps through local proxy",
                    s.system_proxy,
                    Message::ToggleSystemProxy(!s.system_proxy),
                ),
                row![
                    space::horizontal().width(Length::Fixed(36.0)),
                    text("Mode:")
                        .size(self.fs(11.0))
                        .color(theme::text_muted(light)),
                    pick_list(
                        &SystemProxyMode::ALL[..],
                        Some(s.system_proxy_mode),
                        Message::SystemProxyModeSelected,
                    )
                    .text_size(self.fs(11.0))
                    .padding([2, 8]),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                toggle_row(
                    NavGlyph::Shield,
                    "GeoShield",
                    "Timezone, WebRTC, IPv6 & Kill Switch",
                    s.geoshield_enabled,
                    Message::ToggleGeoShield(!s.geoshield_enabled),
                ),
                space::vertical(),
                rule::horizontal(1),
                local_proxies,
            ]
            .spacing(10),
        )
        .padding(Padding {
            top: 18.0,
            right: 18.0,
            bottom: 14.0,
            left: 18.0,
        })
        .width(Length::FillPortion(38))
        .height(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        // Bottom Full-Width Smooth Traffic Card
        let mut range_pills = row![].spacing(4).align_y(Alignment::Center);
        for w in GraphWindow::ALL {
            let active = self.graph_window == w;
            range_pills = range_pills.push(
                button(text(w.label()).size(self.fs(11.0)))
                    .padding([3, 8])
                    .style(move |t, st| theme::range_button(t, st, active))
                    .on_press(Message::SetGraphWindow(w)),
            );
        }

        let down_now = if running {
            format_speed(self.traffic.current_down_bps)
        } else {
            "0 B/s".into()
        };
        let up_now = if running {
            format_speed(self.traffic.current_up_bps)
        } else {
            "0 B/s".into()
        };

        let traffic_header = row![
            column![
                text("Traffic")
                    .size(self.fs(15.0))
                    .color(theme::text_primary(light)),
                row![
                    text(self.graph_window.subtitle())
                        .size(self.fs(11.0))
                        .color(theme::text_muted(light)),
                    space::horizontal().width(Length::Fixed(10.0)),
                    range_pills,
                ]
                .align_y(Alignment::Center),
            ]
            .spacing(4),
            space::horizontal(),
            column![
                text("↓ Download")
                    .size(self.fs(11.0))
                    .color(theme::inbound(light)),
                text(down_now)
                    .size(self.fs(20.0))
                    .color(theme::text_primary(light)),
                text(format!("Total {}", format_total_bytes(self.traffic.total_down)))
                    .size(self.fs(10.5))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2)
            .align_x(Alignment::End),
            space::horizontal().width(Length::Fixed(24.0)),
            column![
                text("↑ Upload")
                    .size(self.fs(11.0))
                    .color(theme::outbound(light)),
                text(up_now)
                    .size(self.fs(20.0))
                    .color(theme::text_primary(light)),
                text(format!("Total {}", format_total_bytes(self.traffic.total_up)))
                    .size(self.fs(10.5))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2)
            .align_x(Alignment::End),
        ]
        .align_y(Alignment::Center);

        let traffic_card = container(
            column![
                traffic_header,
                canvas(SpeedGraph {
                    history: &self.traffic.history,
                    window: self.graph_window,
                    is_light: light,
                    opacity,
                    font_scale: self.font_scale(),
                })
                .width(Length::Fill)
                .height(Length::Fill),
            ]
            .spacing(8),
        )
        .padding(Padding {
            top: 14.0,
            right: 20.0,
            bottom: 12.0,
            left: 20.0,
        })
        .width(Length::Fill)
        .height(Length::FillPortion(46))
        .style(move |t| theme::card(t, opacity));

        let top_row = row![hero_card, controls_card]
            .spacing(14)
            .width(Length::Fill)
            .height(Length::FillPortion(54));

        column![top_row, traffic_card]
            .spacing(14)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    // =========================================================================
    // 2. PROFILES SECTION (Unified Inline Add Config/Sub + Inline Group Rename + Select All)
    // =========================================================================

    fn view_profiles_section(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let show_add = self.show_add_drawer;

        let header = row![
            column![
                text("Profiles").size(self.fs(20.0)).color(theme::text_primary(light)),
                text("Ctrl+V pastes configs/subs (import_sub) • Ctrl+Click / Ctrl+A select • Ctrl+C copies selected")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2),
            space::horizontal(),
            button(text(if show_add { "× Close Add" } else { "+ Add Config / Sub" }).size(self.fs(11.5)))
                .padding([6, 12])
                .style(move |t, s| theme::action_pill(t, s, !show_add))
                .on_press(Message::ToggleAddDrawer),
            button(text("+ Add DNC").size(self.fs(11.5)))
                .padding([6, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::OpenAddDncModal),
            button(text("Paste").size(self.fs(11.5)))
                .padding([6, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::RequestClipboardPaste),
            button(text("File").size(self.fs(11.5)))
                .padding([6, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::BrowseImportFile),
            button(text("Scan QR").size(self.fs(11.5)))
                .padding([6, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ScanScreenQr),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        // Group tabs with Throne left-click on active tab + right-click on any tab
        let mut tabs = row![].spacing(6).align_y(Alignment::Center);
        for g in self.groups_list() {
            let active = self.selected_group == g;
            let label = if active { format!("{g} ▾") } else { g.clone() };
            let g_left = g.clone();
            let g_right = g;
            let tab_btn = button(text(label).size(self.fs(11.5)))
                .padding([5, 12])
                .style(move |t, s| theme::tab_button(t, s, active))
                .on_press(Message::GroupTabLeftClick(g_left));
            tabs = tabs.push(
                mouse_area(tab_btn).on_right_press(Message::GroupTabRightClick(g_right)),
            );
        }
        tabs = tabs.push(
            button(text("+").size(self.fs(12.0)))
                .padding([5, 10])
                .style(|t, s| theme::tab_button(t, s, false))
                .on_press(Message::ToggleAddDrawer),
        );

        let mut group_bar = row![tabs, space::horizontal()]
            .spacing(8)
            .align_y(Alignment::Center);
        if self.show_search {
            group_bar = group_bar.push(
                text_input("Filter address / name / protocol...", &self.search_query)
                    .on_input(Message::SearchChanged)
                    .width(Length::Fixed(210.0))
                    .size(self.fs(11.5))
                    .padding([4, 10]),
            );
        }
        group_bar = group_bar.push(
            button(text("Test Group").size(self.fs(11.0)))
                .padding([5, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::TestGroup(DiagnosticKind::RealDelay)),
        );
        let show_search = self.show_search;
        group_bar = group_bar.push(
            button(filter_icon(light))
                .padding([5, 9])
                .style(move |t, s| theme::range_button(t, s, show_search))
                .on_press(Message::ToggleSearch),
        );

        let mut col = column![header, group_bar].spacing(8);

        // Inline password prompt for password-encrypted `slipnet-bundle-enc://` bundles
        if self.pending_enc_bundle.is_some() {
            let mut prompt_col = column![
                row![
                    text("Encrypted SlipNet Bundle — Enter Password")
                        .size(self.fs(12.5))
                        .color(theme::text_primary(light)),
                    space::horizontal(),
                    button(text("Cancel").size(self.fs(11.0)))
                        .padding([4, 10])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::CancelEncBundlePrompt),
                ]
                .align_y(Alignment::Center),
                row![
                    text_input("Bundle password...", &self.enc_bundle_password_input)
                        .secure(true)
                        .on_input(Message::EncBundlePasswordChanged)
                        .on_submit(Message::SubmitEncBundlePassword)
                        .width(Length::Fill)
                        .size(self.fs(11.5))
                        .padding([6, 10]),
                    button(
                        text(if self.enc_bundle_busy {
                            "Decrypting..."
                        } else {
                            "Decrypt & Import"
                        })
                        .size(self.fs(11.5)),
                    )
                    .padding([6, 14])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::SubmitEncBundlePassword),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(6);
            if let Some(ref err) = self.enc_bundle_error {
                prompt_col = prompt_col.push(
                    text(err.as_str())
                        .size(self.fs(11.0))
                        .color(Color::from_rgb(0.95, 0.40, 0.40)),
                );
            }
            let prompt_card = container(prompt_col)
                .padding(10)
                .width(Length::Fill)
                .style(move |t| theme::sub_card(t, opacity));
            col = col.push(prompt_card);
        }

        // Unified Inline Add Drawer (Config link/JSON + New Subscription Group TOGETHER — no separate windows!)
        if self.show_add_drawer {
            let add_drawer = container(
                column![
                    row![
                        text_input(
                            "Paste proxy link(s), sing-box JSON, OR https:// subscription URL...",
                            &self.unified_add_input
                        )
                        .on_input(Message::UnifiedAddInputChanged)
                        .on_submit(Message::SubmitUnifiedAdd)
                        .width(Length::Fill)
                        .size(self.fs(11.5))
                        .padding([6, 10]),
                        button(text("+ Add").size(self.fs(11.5)))
                            .padding([6, 14])
                            .style(|t, s| theme::action_pill(t, s, true))
                            .on_press(Message::SubmitUnifiedAdd),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                    row![
                        text("Group:").size(self.fs(11.0)).color(theme::text_muted(light)),
                        text_input(
                            &format!("{} (or import_sub for URL)", self.selected_group),
                            &self.unified_group_input
                        )
                        .on_input(Message::UnifiedGroupInputChanged)
                        .on_submit(Message::SubmitUnifiedAdd)
                        .width(Length::Fixed(220.0))
                        .size(self.fs(11.5))
                        .padding([4, 8]),
                        text("Sub Header:").size(self.fs(11.0)).color(theme::text_muted(light)),
                        text_input("xray / sing-box", &self.sub_header_input)
                            .on_input(Message::SubHeaderChanged)
                            .width(Length::Fixed(110.0))
                            .size(self.fs(11.5))
                            .padding([4, 8]),
                        space::horizontal(),
                        button(text("QR Image").size(self.fs(11.0)))
                            .padding([4, 9])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::ImportQrImage),
                        button(text("Update All Subs").size(self.fs(11.0)))
                            .padding([4, 9])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::UpdateAllSubscriptions),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                ]
                .spacing(7),
            )
            .padding(10)
            .width(Length::Fill)
            .style(move |t| theme::sub_card(t, opacity));
            col = col.push(add_drawer);
        }

        // Inline Group / Subscription Rename & Edit Strip (no popup window! Appears automatically on Ctrl+V sub import!)
        if let Some(idx) = self.editing_sub_idx {
            let has_http_url = is_http_subscription_url(&self.edit_sub_url);
            let mut edit_top = row![
                text("Group Name:").size(self.fs(11.5)).color(theme::accent(light)),
                text_input("import_sub", &self.edit_sub_name)
                    .on_input(Message::EditSubNameChanged)
                    .on_submit(Message::SaveEditSubscription(false))
                    .width(Length::Fixed(165.0))
                    .size(self.fs(11.5))
                    .padding([4, 8]),
                text("Header:").size(self.fs(11.0)).color(theme::text_muted(light)),
                text_input("xray / sing-box", &self.edit_sub_header)
                    .on_input(Message::EditSubHeaderChanged)
                    .on_submit(Message::SaveEditSubscription(false))
                    .width(Length::Fixed(105.0))
                    .size(self.fs(11.5))
                    .padding([4, 8]),
                space::horizontal(),
                button(text("Save").size(self.fs(11.0)))
                    .padding([4, 10])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::SaveEditSubscription(false)),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            if has_http_url {
                edit_top = edit_top.push(
                    button(text("Save & Update").size(self.fs(11.0)))
                        .padding([4, 10])
                        .style(|t, s| theme::range_button(t, s, true))
                        .on_press(Message::SaveEditSubscription(true)),
                );
            }
            edit_top = edit_top
                .push(
                    button(text("Delete").size(self.fs(11.0)))
                        .padding([4, 9])
                        .style(|t, s| theme::menu_item(t, s, true))
                        .on_press(Message::DeleteSubscription(idx)),
                )
                .push(
                    button(text("Done").size(self.fs(11.0)))
                        .padding([4, 9])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::CancelEditSubscription),
                );

            let edit_url_row = row![
                text("Sub URL:").size(self.fs(11.0)).color(theme::text_muted(light)).width(Length::Fixed(62.0)),
                text_input("Optional subscription URL (https://...)", &self.edit_sub_url)
                    .on_input(Message::EditSubUrlChanged)
                    .on_submit(Message::SaveEditSubscription(false))
                    .width(Length::Fill)
                    .size(self.fs(11.5))
                    .padding([4, 8]),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            col = col.push(
                container(column![edit_top, edit_url_row].spacing(6))
                    .padding(10)
                    .width(Length::Fill)
                    .style(theme::selected_card),
            );
        }

        // Selected profile quick action bar
        col = col.push(self.view_selected_action_strip());

        // Server Table
        let table_header = container(
            row![
                text("#").width(Length::Fixed(30.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Type").width(Length::Fixed(68.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Address").width(Length::FillPortion(2)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Name").width(Length::FillPortion(3)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Latency").width(Length::Fixed(96.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Exit / Unlocks").width(Length::Fixed(182.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Speed").width(Length::Fixed(78.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Traffic").width(Length::Fixed(112.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([7, 12])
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
                            .size(self.fs(13.5))
                            .color(theme::text_primary(light)),
                        text("Press Ctrl+V to paste share links, sing-box JSON, or a subscription URL (creates import_sub) — or click + Add Config / Sub.")
                            .size(self.fs(11.5))
                            .color(theme::text_muted(light)),
                    ]
                    .spacing(6),
                )
                .padding(24)
                .width(Length::Fill),
            );
        } else {
            // Hysteresis-windowed fixed-height viewport: renders only visible rows + generous
            // overscan with stable child slots & strict single-line cells (zero jitter or jump).
            let total = visible.len();
            let row_h = self.profile_row_h();
            let vis_count =
                ((self.profiles_view_h / row_h).ceil().max(12.0) as usize)
                    + VIRTUAL_OVERSCAN * 2;
            let start_idx = self.profiles_win_start.min(total.saturating_sub(vis_count));
            let end_idx = (start_idx + vis_count).min(total);

            rows = rows.push(
                space::vertical().height(Length::Fixed(start_idx as f32 * row_h)),
            );

            for (idx, p) in visible[start_idx..end_idx].iter().enumerate() {
                let abs_idx = start_idx + idx;
                let selected = self.selected_profile_ids.contains(&p.id)
                    || self.state.selected_profile_id == Some(p.id);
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
                    theme::inbound(light)
                } else if is_bad {
                    theme::danger(light)
                } else if let Some(ms) = p.latency_ms {
                    if ms < 250 {
                        theme::success(light)
                    } else if ms < 800 {
                        theme::caution(light)
                    } else {
                        theme::accent(light)
                    }
                } else if test_text.contains("0.0%") {
                    theme::success(light)
                } else {
                    theme::text_muted(light)
                };

                let exit_cell: Element<'_, Message> = if is_checking_exit {
                    text("Checking...")
                        .size(self.fs(11.0))
                        .wrapping(text::Wrapping::None)
                        .color(theme::inbound(light))
                        .width(Length::Fixed(182.0))
                        .into()
                } else if !p.unlocks.is_empty() {
                    let mut badges = row![].spacing(3).align_y(Alignment::Center);
                    let max_show = 4usize;
                    for tag in p.unlocks.iter().take(max_show) {
                        let col_b = unlock_badge_color(tag);
                        badges = badges.push(
                            container(
                                text(tag.as_str())
                                    .size(self.fs(9.5))
                                    .wrapping(text::Wrapping::None)
                                    .color(col_b),
                            )
                            .padding([1, 4])
                            .style(move |_| theme::unlock_badge(col_b)),
                        );
                    }
                    if p.unlocks.len() > max_show {
                        badges = badges.push(
                            text(format!("+{}", p.unlocks.len() - max_show))
                                .size(self.fs(9.5))
                                .wrapping(text::Wrapping::None)
                                .color(theme::text_muted(light)),
                        );
                    }
                    container(badges).width(Length::Fixed(182.0)).into()
                } else if let Some(ref loc) = p.exit_location {
                    text(truncate_middle(loc, 24))
                        .size(self.fs(11.0))
                        .wrapping(text::Wrapping::None)
                        .color(theme::text_primary(light))
                        .width(Length::Fixed(182.0))
                        .into()
                } else if let Some(ref ip) = p.exit_ip {
                    text(ip.as_str())
                        .size(self.fs(11.0))
                        .wrapping(text::Wrapping::None)
                        .color(theme::text_primary(light))
                        .width(Length::Fixed(182.0))
                        .into()
                } else {
                    text("")
                        .width(Length::Fixed(182.0))
                        .size(self.fs(11.0))
                        .wrapping(text::Wrapping::None)
                        .into()
                };

                let (speed_str, speed_col) = if is_testing_speed {
                    ("Testing...".to_string(), theme::inbound(light))
                } else if let Some(mbps) = p.speed_mbps {
                    let c = if mbps >= 20.0 {
                        theme::success(light)
                    } else if mbps >= 5.0 {
                        theme::caution(light)
                    } else {
                        theme::danger(light)
                    };
                    (format!("{mbps:.1} Mbps"), c)
                } else {
                    (String::new(), theme::text_muted(light))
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
                    "●".to_string()
                } else {
                    format!("{}", abs_idx + 1)
                };

                let addr_display = truncate_middle(&format!("{}:{}", p.address, p.port), 30);
                let name_display = truncate_middle(&p.name, 42);

                let row_inner = container(
                    row![
                        text(idx_str)
                            .width(Length::Fixed(30.0))
                            .size(self.fs(11.5))
                            .wrapping(text::Wrapping::None)
                            .color(if running_this {
                                theme::success(light)
                            } else {
                                theme::text_muted(light)
                            }),
                        text(&p.protocol)
                            .width(Length::Fixed(78.0))
                            .size(self.fs(11.0))
                            .wrapping(text::Wrapping::None)
                            .color(theme::accent(light)),
                        text(addr_display)
                            .width(Length::FillPortion(2))
                            .size(self.fs(11.0))
                            .wrapping(text::Wrapping::None)
                            .color(theme::text_muted(light)),
                        text(name_display)
                            .width(Length::FillPortion(3))
                            .size(self.fs(11.5))
                            .wrapping(text::Wrapping::None)
                            .color(theme::text_primary(light)),
                        text(test_text)
                            .width(Length::Fixed(96.0))
                            .size(self.fs(11.0))
                            .wrapping(text::Wrapping::None)
                            .color(test_color),
                        exit_cell,
                        text(speed_str)
                            .width(Length::Fixed(78.0))
                            .size(self.fs(11.0))
                            .wrapping(text::Wrapping::None)
                            .color(speed_col),
                        text(traffic_str)
                            .width(Length::Fixed(112.0))
                            .size(self.fs(10.5))
                            .wrapping(text::Wrapping::None)
                            .color(theme::text_muted(light)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([0, 12])
                .center_y(Length::Fixed(row_h))
                .width(Length::Fill)
                .style(move |t| theme::table_row(t, abs_idx, selected, running_this, opacity));

                let pid = p.id;
                let clickable_row = mouse_area(row_inner)
                    .on_press(Message::RowLeftClick(pid))
                    .on_double_click(Message::RowDoubleClick(pid))
                    .on_right_press(Message::RowRightClick(pid));

                rows = rows.push(clickable_row);
            }

            rows = rows.push(
                space::vertical()
                    .height(Length::Fixed((total - end_idx) as f32 * row_h)),
            );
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
        table_col = table_col.push(table_header);
        table_col = table_col.push(
            scrollable(rows)
                .id(Id::new(SCROLL_PROFILES_ID))
                .height(Length::Fill)
                .on_scroll(|vp| Message::ProfilesScrolled(vp.absolute_offset().y, vp.bounds().height)),
        );

        let table_card = container(table_col)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |t| theme::table_surface(t, opacity));

        col.push(table_card)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_selected_action_strip(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let Some(sel) = self.selected_profile() else {
            return container(
                text("Tip: Press Ctrl+V anywhere to paste share links, sing-box JSON, or a subscription URL.")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            )
            .padding([6, 12])
            .width(Length::Fill)
            .style(move |t| theme::sub_card(t, opacity))
            .into();
        };

        let pid = sel.id;
        let is_running_this = self.runtime.is_running() && self.running_profile_id == Some(pid);
        let multi = self.selected_profile_ids.len();
        let sel_label = if multi > 1 {
            format!("{multi} profiles selected")
        } else {
            format!("{} [{}]", truncate_middle(&sel.name, 24), sel.protocol)
        };

        let pill = |label: &'static str, msg: Message, accent_on: bool| {
            button(text(label).size(self.fs(10.5)))
                .padding([4, 8])
                .style(move |t, s| theme::action_pill(t, s, accent_on))
                .on_press(msg)
        };

        container(
            row![
                text(sel_label)
                    .size(self.fs(11.0))
                    .color(theme::text_primary(light)),
                space::horizontal(),
                if is_running_this {
                    pill("■ Stop", Message::StopCore, false)
                } else {
                    pill("▶ Connect", Message::ConnectProfile(pid), true)
                },
                pill("Real-Delay", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::RealDelay), false),
                pill("WS", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Ws), false),
                pill("TCPing", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Tcping), false),
                pill("Ping", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Ping), false),
                pill("Loss", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Loss), false),
                pill("Unlocks", Message::CheckExitAndUnlocks, false),
                pill("Speed", Message::RunSpeedTest, false),
                pill("Select All", Message::SelectAllProfiles, false),
                pill("✎ Edit", Message::OpenEditProfile(pid), false),
                pill("QR", Message::ShowProfileQr(pid), false),
                pill("Copy", Message::CopyProfileLink(pid), false),
                pill("More ▾", Message::OpenRowMenu(pid), false),
            ]
            .spacing(4)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .width(Length::Fill)
        .style(move |t| theme::sub_card(t, opacity))
        .into()
    }

    fn view_sub_info_bar<'a>(
        &'a self,
        sub_idx: usize,
        sub: &'a SubscriptionItem,
        info: &'a SubscriptionInfo,
    ) -> Element<'a, Message> {
        let light = self.is_light();
        let title = info
            .profile_title
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&sub.name);

        let sub_name_btn = button(text(format!("{title} ▾")).size(self.fs(12.0)))
            .padding([3, 8])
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
                    theme::danger(light)
                } else if pct >= 75 {
                    theme::caution(light)
                } else {
                    theme::success(light)
                };
                let bar_width = 132.0f32;
                let inner_width = bar_width - 4.0;
                let fill_width = (inner_width * ratio as f32)
                    .round()
                    .clamp(if used > 0 { 2.0 } else { 0.0 }, inner_width);
                let fill = container(space::horizontal().width(Length::Fixed(fill_width)))
                    .height(Length::Fixed(7.0))
                    .style(move |_theme| theme::progress_fill(bar_color));
                let track = container(fill)
                    .width(Length::Fixed(bar_width))
                    .height(Length::Fixed(9.0))
                    .padding(1)
                    .style(theme::progress_track);

                bar = bar.push(track);
                bar = bar.push(
                    text(format!(
                        "{} / {} ({pct}%)",
                        format_total_bytes(used),
                        format_total_bytes(total)
                    ))
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
                );
            } else {
                bar = bar.push(
                    text(format!("{} / ∞", format_total_bytes(used)))
                        .size(self.fs(11.0))
                        .color(theme::text_muted(light)),
                );
            }
        } else if info.upload.is_some() || info.download.is_some() {
            bar = bar.push(
                text(format!("Used: {}", format_total_bytes(used)))
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            );
        }

        if let Some(exp) = info.expire {
            let (exp_label, exp_color) = format_sub_expiry(exp);
            bar = bar.push(text("•").size(self.fs(11.0)).color(theme::text_muted(light)));
            bar = bar.push(text(exp_label).size(self.fs(11.0)).color(exp_color));
        }

        bar = bar.push(space::horizontal());

        if let Some(ref portal) = info.web_page_url {
            let url = portal.clone();
            bar = bar.push(
                button(text("↗ Portal").size(self.fs(11.0)))
                    .padding([3, 8])
                    .style(|t, s| theme::menu_item(t, s, false))
                    .on_press(Message::OpenExternalUrl(url)),
            );
        }
        if let Some(ref support) = info.support_url {
            let url = support.clone();
            bar = bar.push(
                button(text("✉ Support").size(self.fs(11.0)))
                    .padding([3, 8])
                    .style(|t, s| theme::menu_item(t, s, false))
                    .on_press(Message::OpenExternalUrl(url)),
            );
        }

        let updating = self.updating_subs.contains(&sub_idx);
        bar = bar.push(
            button(text(if updating { "..." } else { "↻ Update" }).size(self.fs(11.0)))
                .padding([3, 8])
                .style(|t, s| theme::menu_item(t, s, false))
                .on_press(Message::UpdateSubscription(sub_idx)),
        );

        let opacity = self.state.settings.window_opacity;
        container(bar)
            .padding([6, 12])
            .width(Length::Fill)
            .style(move |t| theme::sub_info_bar(t, opacity))
            .into()
    }

    // =========================================================================
    // 3. ACTIVITY SECTION (Connections + Fast-Scroll Logs + Custom Diagnostics + Runtime Stats)
    // =========================================================================

    fn view_activity_section(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;

        let seg_btn = |label: &'static str, tab: ActivityTab| {
            let active = self.activity_tab == tab;
            button(text(label).size(self.fs(12.0)))
                .padding([6, 14])
                .style(move |t, s| theme::tab_button(t, s, active))
                .on_press(Message::SwitchActivityTab(tab))
        };

        let header = row![
            column![
                text("Activity & Diagnostics")
                    .size(self.fs(20.0))
                    .color(theme::text_primary(light)),
                text("Live connections, fast logs, custom URL/WS diagnostics, and runtime stats")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2),
            space::horizontal(),
            seg_btn("Connections", ActivityTab::Connections),
            seg_btn("Logs", ActivityTab::Logs),
            seg_btn("Diagnostics", ActivityTab::Diagnostics),
            seg_btn("Runtime Stats", ActivityTab::RuntimeStats),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let body: Element<'_, Message> = match self.activity_tab {
            ActivityTab::Connections => self.view_connections_tab(),
            ActivityTab::Logs => self.view_logs_tab(),
            ActivityTab::Diagnostics => self.view_diagnostics_tab(),
            ActivityTab::RuntimeStats => self.view_runtime_stats_tab(),
        };

        let body_card = container(body)
            .padding(14)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |t| theme::card(t, opacity));

        column![header, body_card]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_logs_tab(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let fbtn = |label: &'static str, f: LogFilter| {
            let active = self.log_filter == f;
            button(text(label).size(self.fs(11.0)))
                .padding([4, 10])
                .style(move |t, s| theme::range_button(t, s, active))
                .on_press(Message::LogFilterChanged(f))
        };

        let toolbar = row![
            fbtn("All", LogFilter::All),
            fbtn("Info", LogFilter::Info),
            fbtn("Warn", LogFilter::Warn),
            fbtn("Error", LogFilter::Error),
            fbtn("Debug", LogFilter::Debug),
            space::horizontal().width(Length::Fixed(10.0)),
            text("Level:").size(self.fs(11.0)).color(theme::text_muted(light)),
            pick_list(
                &LOG_LEVELS[..],
                LOG_LEVELS
                    .iter()
                    .copied()
                    .find(|l| *l == self.state.settings.log_level),
                |s: &str| Message::LogLevelSelected(s.to_string()),
            )
            .text_size(self.fs(11.0))
            .padding([3, 8]),
            space::horizontal(),
            button(text("Copy").size(self.fs(11.0)))
                .padding([4, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyLogs),
            button(text("Clear").size(self.fs(11.0)))
                .padding([4, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearLogs),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        // Hysteresis-windowed single-text viewport with exact absolute line height and no line
        // wrapping: total content height is mathematically invariant so scrolling never jumps!
        let total = self.filtered_log_lines.len();
        let line_h = self.log_line_h();
        let vis_count = ((self.logs_view_h / line_h).ceil().max(18.0) as usize)
            + VIRTUAL_OVERSCAN * 2;
        let start_idx = self.logs_win_start.min(total.saturating_sub(vis_count));
        let end_idx = (start_idx + vis_count).min(total);

        let visible_chunk = if start_idx < end_idx {
            self.filtered_log_lines[start_idx..end_idx].join("\n")
        } else {
            String::new()
        };

        let log_col = column![
            space::vertical().height(Length::Fixed(start_idx as f32 * line_h)),
            text(visible_chunk)
                .font(Font::MONOSPACE)
                .size(self.fs(11.5))
                .line_height(text::LineHeight::Absolute(Pixels(line_h)))
                .wrapping(text::Wrapping::None)
                .color(theme::text_primary(light)),
            space::vertical().height(Length::Fixed((total - end_idx) as f32 * line_h)),
        ]
        .spacing(0)
        .padding(8);

        column![
            toolbar,
            container(
                scrollable(log_col)
                    .id(Id::new(SCROLL_LOGS_ID))
                    .direction(scrollable::Direction::Both {
                        vertical: scrollable::Scrollbar::default(),
                        horizontal: scrollable::Scrollbar::default(),
                    })
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .on_scroll(|vp| Message::LogsScrolled(vp.absolute_offset().y, vp.bounds().height)),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |t| theme::terminal_box(t, opacity)),
        ]
        .spacing(8)
        .into()
    }

    fn view_connections_tab(&self) -> Element<'_, Message> {
        let light = self.is_light();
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
                .width(Length::Fixed(320.0))
                .size(self.fs(11.5))
                .padding([5, 10]),
            text(format!("{} tracked", filtered.len()))
                .size(self.fs(11.0))
                .color(theme::text_muted(light)),
            space::horizontal(),
            button(text("Clear").size(self.fs(11.0)))
                .padding([4, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearConnections),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut apps_strip = row![
            text("Apps using VPN:")
                .size(self.fs(11.0))
                .color(theme::text_muted(light)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if self.active_vpn_apps.is_empty() {
            apps_strip = apps_strip.push(
                text(if self.runtime.is_running() {
                    "No active app sockets right now (browse or open an app to detect)"
                } else {
                    "Disconnected"
                })
                .size(self.fs(11.0))
                .color(theme::text_muted(light)),
            );
        } else {
            for usage in self.active_vpn_apps.iter().take(10) {
                let active_filter = self.conn_filter.eq_ignore_ascii_case(&usage.app_name);
                let app_for_msg = usage.app_name.clone();
                apps_strip = apps_strip.push(
                    button(text(format!("{} ({})", usage.app_name, usage.connections)).size(self.fs(10.5)))
                        .padding([3, 9])
                        .style(move |t, s| theme::range_button(t, s, active_filter))
                        .on_press(Message::FilterByApp(app_for_msg)),
                );
            }
        }

        let header = container(
            row![
                text("Time").width(Length::Fixed(72.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("App").width(Length::Fixed(126.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Proto").width(Length::Fixed(76.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Destination").width(Length::Fill).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Outbound").width(Length::Fixed(98.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
                text("Hits").width(Length::Fixed(48.0)).size(self.fs(11.0)).color(theme::text_muted(light)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .width(Length::Fill)
        .style(move |t| theme::table_header(t, opacity));

        let mut list = column![].spacing(0);
        if filtered.is_empty() {
            list = list.push(
                container(
                    text("No connections captured yet. Connect a profile and browse to inspect live apps and routes.")
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                )
                .padding(18),
            );
        } else {
            let total = filtered.len();
            let row_h = self.conn_row_h();
            let vis_count = ((self.conns_view_h / row_h).ceil().max(12.0) as usize)
                + VIRTUAL_OVERSCAN * 2;
            let start_idx = self.conns_win_start.min(total.saturating_sub(vis_count));
            let end_idx = (start_idx + vis_count).min(total);

            list = list.push(
                space::vertical().height(Length::Fixed(start_idx as f32 * row_h)),
            );
            for (idx, c) in filtered[start_idx..end_idx].iter().enumerate() {
                let abs_idx = start_idx + idx;
                let ob_col = if c.failed {
                    theme::danger(light)
                } else if c.outbound.eq_ignore_ascii_case("direct") {
                    theme::success(light)
                } else if c.outbound.eq_ignore_ascii_case("block")
                    || c.outbound.eq_ignore_ascii_case("reject")
                {
                    theme::danger(light)
                } else {
                    theme::inbound(light)
                };
                let ob_label = if c.failed {
                    format!("{} (err)", c.outbound)
                } else {
                    c.outbound.clone()
                };
                let app_text = if c.app.is_empty() {
                    "—".to_string()
                } else {
                    truncate_middle(&c.app, 18)
                };
                let dest_text = truncate_middle(&c.destination, 56);
                let app_col = if c.app.is_empty() {
                    theme::text_muted(light)
                } else {
                    theme::accent(light)
                };
                list = list.push(
                    container(
                        row![
                            text(c.last_seen.as_str())
                                .width(Length::Fixed(72.0))
                                .size(self.fs(11.0))
                                .wrapping(text::Wrapping::None)
                                .color(theme::text_muted(light)),
                            text(app_text)
                                .width(Length::Fixed(126.0))
                                .size(self.fs(11.0))
                                .wrapping(text::Wrapping::None)
                                .color(app_col),
                            text(c.protocol.as_str())
                                .width(Length::Fixed(76.0))
                                .size(self.fs(11.0))
                                .wrapping(text::Wrapping::None)
                                .color(theme::text_muted(light)),
                            text(dest_text)
                                .width(Length::Fill)
                                .size(self.fs(11.5))
                                .wrapping(text::Wrapping::None)
                                .color(theme::text_primary(light)),
                            text(ob_label)
                                .width(Length::Fixed(98.0))
                                .size(self.fs(11.0))
                                .wrapping(text::Wrapping::None)
                                .color(ob_col),
                            text(c.hits.to_string())
                                .width(Length::Fixed(48.0))
                                .size(self.fs(11.0))
                                .wrapping(text::Wrapping::None)
                                .color(theme::text_muted(light)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding([0, 10])
                    .center_y(Length::Fixed(row_h))
                    .width(Length::Fill)
                    .style(move |t| theme::table_row(t, abs_idx, false, false, opacity)),
                );
            }
            list = list.push(
                space::vertical().height(Length::Fixed((total - end_idx) as f32 * row_h)),
            );
        }

        column![
            toolbar,
            apps_strip,
            container(
                column![
                    header,
                    scrollable(list)
                        .id(Id::new(SCROLL_CONNS_ID))
                        .height(Length::Fill)
                        .on_scroll(|vp| Message::ConnsScrolled(
                            vp.absolute_offset().y,
                            vp.bounds().height
                        )),
                ]
                .spacing(0),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |t| theme::terminal_box(t, opacity)),
        ]
        .spacing(8)
        .into()
    }

    fn view_diagnostics_tab(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let dbtn = |label: &'static str, kind: DiagnosticKind| {
            button(text(label).size(self.fs(11.0)))
                .padding([5, 10])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::RunDiagnosticInActivity(kind))
        };

        let target_label = self
            .selected_profile()
            .map(|p| format!("Target: {} ({}:{})", p.name, p.address, p.port))
            .unwrap_or_else(|| "Target: none (select a server in Profiles)".into());

        let target_row = row![
            text(target_label)
                .size(self.fs(11.5))
                .color(theme::accent(light)),
            space::horizontal(),
            text("Probes (-n):").size(self.fs(11.0)).color(theme::text_muted(light)),
            text_input("3", &self.diag_count_input)
                .on_input(Message::DiagCountChanged)
                .width(Length::Fixed(48.0))
                .size(self.fs(11.0))
                .padding([3, 6]),
            text("Timeout s (-t):").size(self.fs(11.0)).color(theme::text_muted(light)),
            text_input("6", &self.diag_timeout_input)
                .on_input(Message::DiagTimeoutChanged)
                .width(Length::Fixed(48.0))
                .size(self.fs(11.0))
                .padding([3, 6]),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let url_row = row![
            text("HTTP URL:").size(self.fs(11.0)).color(theme::text_muted(light)),
            text_input("https://www.gstatic.com/generate_204", &self.state.settings.diag_url)
                .on_input(Message::DiagUrlChanged)
                .width(Length::FillPortion(1))
                .size(self.fs(11.0))
                .padding([4, 8]),
            text("WS URL:").size(self.fs(11.0)).color(theme::text_muted(light)),
            text_input("wss://echo.websocket.org/", &self.state.settings.ws_url)
                .on_input(Message::WsUrlChanged)
                .width(Length::FillPortion(1))
                .size(self.fs(11.0))
                .padding([4, 8]),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let btn_row = row![
            dbtn("Real-Delay", DiagnosticKind::RealDelay),
            dbtn("WS Test", DiagnosticKind::Ws),
            dbtn("TCPing", DiagnosticKind::Tcping),
            dbtn("Ping", DiagnosticKind::Ping),
            dbtn("Loss", DiagnosticKind::Loss),
            dbtn("All", DiagnosticKind::All),
            dbtn("Info", DiagnosticKind::Info),
            dbtn("GeoShield Audit", DiagnosticKind::GeoShieldCheck),
            space::horizontal(),
            text(if self.diag_busy { "Running..." } else { "" })
                .size(self.fs(11.0))
                .color(theme::inbound(light)),
            button(text("Copy").size(self.fs(11.0)))
                .padding([5, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyDiag),
            button(text("Clear").size(self.fs(11.0)))
                .padding([5, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearDiag),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let output_box = container(
            scrollable(
                container(
                    text(&self.diag_output)
                        .font(Font::MONOSPACE)
                        .size(self.fs(11.5))
                        .line_height(1.45)
                        .color(theme::text_primary(light)),
                )
                .padding(10)
                .width(Length::Fill),
            )
            .id(Id::new(SCROLL_DIAG_ID))
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |t| theme::terminal_box(t, opacity));

        column![target_row, url_row, btn_row, output_box]
            .spacing(8)
            .into()
    }

    fn view_runtime_stats_tab(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let running = self.runtime.is_running();
        let active_prof = self
            .running_profile_id
            .and_then(|rid| self.state.profiles.iter().find(|p| p.id == rid))
            .or_else(|| self.selected_profile());

        let uptime_str = if running {
            let s = self.runtime.uptime_secs();
            format!("Connected ({:02}:{:02}:{:02})", s / 3600, (s % 3600) / 60, s % 60)
        } else {
            "Disconnected".into()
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
                    .width(Length::Fixed(132.0))
                    .size(self.fs(11.5))
                    .color(theme::text_muted(light)),
                text(v)
                    .size(self.fs(11.5))
                    .color(val_col.unwrap_or_else(|| theme::text_primary(light))),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
        };

        let left_card = container(
            column![
                text("Core & Inbound Runtime")
                    .size(self.fs(13.5))
                    .color(theme::text_primary(light)),
                rule::horizontal(1),
                kv("Core Engine", self.state.settings.core.short_label().into(), None),
                kv(
                    "Status",
                    uptime_str,
                    Some(if running {
                        theme::success(light)
                    } else {
                        theme::text_muted(light)
                    }),
                ),
                kv(
                    "Active Profile",
                    active_prof
                        .map(|p| format!("[{}] {}", p.group, p.name))
                        .unwrap_or_else(|| "None".into()),
                    None,
                ),
                kv("Routing Mode", self.state.settings.routing_mode.to_string(), None),
                kv(
                    "Tunnel / Proxy",
                    format!(
                        "TUN: {}  •  SysProxy: {} ({})",
                        if self.state.settings.system_tun { "ON" } else { "OFF" },
                        if self.state.settings.system_proxy { "ON" } else { "OFF" },
                        self.state.settings.system_proxy_mode
                    ),
                    None,
                ),
                kv(
                    "Inbound Ports",
                    format!(
                        "SOCKS5 {}:{}  •  HTTP {}:{}",
                        self.state.settings.listen_host(),
                        self.state.settings.socks_port,
                        self.state.settings.listen_host(),
                        self.state.settings.http_port
                    ),
                    None,
                ),
                kv("Memory (RSS)", format!("GUI: {gui_rss}  •  Core: {core_rss}"), None),
            ]
            .spacing(8),
        )
        .padding(14)
        .width(Length::FillPortion(1))
        .style(move |t| theme::sub_card(t, opacity));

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
            text("Service Unlocks")
                .width(Length::Fixed(132.0))
                .size(self.fs(11.5))
                .color(theme::text_muted(light)),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let unlocks = active_prof.map(|p| p.unlocks.as_slice()).unwrap_or(&[]);
        if unlocks.is_empty() {
            unlock_row = unlock_row.push(
                text("Not checked")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            );
        } else {
            for tag in unlocks {
                let col = unlock_badge_color(tag);
                unlock_row = unlock_row.push(
                    container(text(tag.as_str()).size(self.fs(10.0)).color(col))
                        .padding([2, 6])
                        .style(move |_| theme::unlock_badge(col)),
                );
            }
        }

        let right_card = container(
            column![
                row![
                    text("Exit IP, Unlocks & Throughput")
                        .size(self.fs(13.5))
                        .color(theme::text_primary(light)),
                    space::horizontal(),
                    button(text("Check Exit & Unlocks").size(self.fs(11.0)))
                        .padding([4, 9])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::CheckExitAndUnlocks),
                    button(text("Speed Test").size(self.fs(11.0)))
                        .padding([4, 9])
                        .style(|t, s| theme::action_pill(t, s, false))
                        .on_press(Message::RunSpeedTest),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                rule::horizontal(1),
                kv("Exit IP / Geo", format!("{exit_ip}  ({exit_loc})"), None),
                kv("Exit ISP", exit_isp, None),
                unlock_row,
                kv("Speed Test", speed_str, Some(theme::success(light))),
                kv(
                    "Live / Peak",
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
                    "Session Totals",
                    format!(
                        "↓ {}  •  ↑ {}  •  {} tracked",
                        format_total_bytes(self.traffic.total_down),
                        format_total_bytes(self.traffic.total_up),
                        self.connections.len()
                    ),
                    None,
                ),
                kv(
                    "Apps Using VPN",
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
                    Some(theme::accent(light)),
                ),
            ]
            .spacing(8),
        )
        .padding(14)
        .width(Length::FillPortion(1))
        .style(move |t| theme::sub_card(t, opacity));

        scrollable(row![left_card, right_card].spacing(14).width(Length::Fill))
            .id(Id::new(SCROLL_STATS_ID))
            .height(Length::Fill)
            .into()
    }

    // =========================================================================
    // 4. PROXY SECTION (Routing Rules + Full GeoShield Privacy Control Center)
    // =========================================================================

    fn view_proxy_section(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let s = &self.state.settings;
        let running = self.runtime.is_running();
        let using_rcore = s.core == CoreEngine::Rcore;

        let ptab = |label: &'static str, tab: ProxyTab| {
            let active = self.proxy_tab == tab;
            button(text(label).size(self.fs(12.0)))
                .padding([6, 14])
                .style(move |t, st| theme::tab_button(t, st, active))
                .on_press(Message::SwitchProxyTab(tab))
        };

        let header = row![
            column![
                text("Proxy, Routing & GeoShield")
                    .size(self.fs(20.0))
                    .color(theme::text_primary(light)),
                text("Split-routing modes, custom domain overrides, and built-in pure-Rust GeoShield privacy protection")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2),
            space::horizontal(),
            ptab("GeoShield", ProxyTab::GeoShield),
            ptab("Routing Rules", ProxyTab::Routing),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut mode_row = row![].spacing(8).align_y(Alignment::Center);
        for mode in RoutingMode::ALL {
            let active = s.routing_mode == mode;
            let short = match mode {
                RoutingMode::RuleBypassIran => "Bypass Iran",
                RoutingMode::RuleBypassLan => "Bypass LAN",
                RoutingMode::Global => "Global Proxy",
                RoutingMode::Direct => "Direct All",
            };
            mode_row = mode_row.push(
                button(text(short).size(self.fs(11.5)))
                    .padding([6, 13])
                    .style(move |t, st| theme::tab_button(t, st, active))
                    .on_press(Message::RoutingModeSelected(mode)),
            );
        }

        let routing_card = container(
            column![
                text("Routing & Bypass Rules")
                    .size(self.fs(14.5))
                    .color(theme::text_primary(light)),
                mode_row,
                row![
                    text("Direct Domains:")
                        .width(Length::Fixed(122.0))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("e.g. .ir, local.lan (comma-separated)", &s.custom_direct_domains)
                        .on_input(Message::CustomDirectChanged)
                        .size(self.fs(11.5))
                        .padding([5, 10]),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    text("Proxy Domains:")
                        .width(Length::Fixed(122.0))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("e.g. github.com, openai.com", &s.custom_proxy_domains)
                        .on_input(Message::CustomProxyChanged)
                        .size(self.fs(11.5))
                        .padding([5, 10]),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    text("Block Domains:")
                        .width(Length::Fixed(122.0))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("e.g. ads.example.com", &s.custom_block_domains)
                        .on_input(Message::CustomBlockChanged)
                        .size(self.fs(11.5))
                        .padding([5, 10]),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        let active_preset = find_geoshield_preset_choice(&s.geoshield_preset);
        let active_poll = find_geoshield_poll_choice(s.geoshield_poll_secs);

        let (gs_status_text, gs_status_col) = if !using_rcore {
            (
                "Requires `rcore` core engine — switch to rcore in Settings",
                theme::caution(light),
            )
        } else if s.geoshield_enabled && running {
            (
                "Active — OS elevation handled automatically; restores cleanly when disconnected",
                theme::success(light),
            )
        } else if s.geoshield_enabled {
            (
                "Armed — elevates & activates automatically when you connect",
                theme::inbound(light),
            )
        } else {
            (
                "Disabled — turn on to align OS timezone/locale, lock location, block WebRTC/IPv6 leaks & arm Kill Switch",
                theme::text_muted(light),
            )
        };

        let left_toggles = column![
            text("Location & OS Alignment")
                .size(self.fs(12.0))
                .color(theme::accent(light)),
            checkbox(s.geoshield_sync_tz)
                .label("Timezone Sync (600 CLDR zones)")
                .on_toggle(Message::ToggleGeoShieldTz)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_sync_locale)
                .label("Region & Locale Sync (249 GeoIDs)")
                .on_toggle(Message::ToggleGeoShieldLocale)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_spoof_location)
                .label("OS Location Sensor Lockdown")
                .on_toggle(Message::ToggleGeoShieldLocation)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_kill_switch)
                .label("Fail-Closed VPN Kill Switch")
                .on_toggle(Message::ToggleGeoShieldKillSwitch)
                .text_size(self.fs(11.5)),
        ]
        .spacing(7)
        .width(Length::FillPortion(1));

        let right_toggles = column![
            text("Network & Browser Leak Shield")
                .size(self.fs(12.0))
                .color(theme::accent(light)),
            checkbox(s.geoshield_webrtc)
                .label("WebRTC Policy + STUN Port Block")
                .on_toggle(Message::ToggleGeoShieldWebRtc)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_webrtc_strict)
                .label("WebRTC Strict (disable_non_proxied_udp)")
                .on_toggle(Message::ToggleGeoShieldWebRtcStrict)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_doh)
                .label("Zero-ECS Browser DoH (1.1.1.1 / 1.0.0.1)")
                .on_toggle(Message::ToggleGeoShieldDoh)
                .text_size(self.fs(11.5)),
            checkbox(s.geoshield_block_ipv6)
                .label("Block IPv6 Leaks on IPv4-Only Exits")
                .on_toggle(Message::ToggleGeoShieldIpv6)
                .text_size(self.fs(11.5)),
        ]
        .spacing(7)
        .width(Length::FillPortion(1));

        let bridge_hint = if s.geoshield_bridge_enabled && s.geoshield_bridge_port > 0 {
            format!("http://127.0.0.1:{} (MV3 Browser Companion API)", s.geoshield_bridge_port)
        } else {
            "Bridge disabled".into()
        };

        let mut gs_actions = row![
            button(text("Run Leak Audit").size(self.fs(11.5)))
                .padding([6, 12])
                .style(|t, st| theme::action_pill(t, st, false))
                .on_press(Message::RunDiagnosticInActivity(DiagnosticKind::GeoShieldCheck)),
            button(text("Restore OS Defaults").size(self.fs(11.5)))
                .padding([6, 12])
                .style(|t, st| theme::action_pill(t, st, false))
                .on_press(Message::RestoreGeoShieldOsDefaults),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if running {
            gs_actions = gs_actions.push(
                button(text("Apply & Restart Core").size(self.fs(11.5)))
                    .padding([6, 14])
                    .style(|t, st| theme::action_pill(t, st, true))
                    .on_press(Message::ApplyGeoShieldAndRestart),
            );
        }

        let gs_enabled = s.geoshield_enabled;
        let geoshield_card = container(
            column![
                row![
                    container(nav_icon(
                        NavGlyph::Shield,
                        if gs_enabled {
                            theme::accent(light)
                        } else {
                            theme::text_muted(light)
                        },
                        13.0
                    ))
                    .center_x(Length::Fixed(26.0))
                    .center_y(Length::Fixed(26.0))
                    .style(move |t| theme::icon_badge(t, gs_enabled)),
                    column![
                        text("GeoShield Privacy Shield")
                            .size(self.fs(14.5))
                            .color(theme::text_primary(light)),
                        text(gs_status_text).size(self.fs(11.0)).color(gs_status_col),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(pill_switch(gs_enabled, light))
                        .padding(0)
                        .style(theme::transparent_button)
                        .on_press(Message::ToggleGeoShield(!gs_enabled)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                rule::horizontal(1),
                row![
                    text("Quick Profile:")
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    button(text("Max Privacy").size(self.fs(11.0)))
                        .padding([4, 10])
                        .style(|t, st| theme::range_button(t, st, false))
                        .on_press(Message::ApplyGeoShieldProfile(
                            GeoShieldQuickProfile::MaxPrivacy
                        )),
                    button(text("Balanced").size(self.fs(11.0)))
                        .padding([4, 10])
                        .style(|t, st| theme::range_button(t, st, false))
                        .on_press(Message::ApplyGeoShieldProfile(
                            GeoShieldQuickProfile::Balanced
                        )),
                    button(text("Minimal").size(self.fs(11.0)))
                        .padding([4, 10])
                        .style(|t, st| theme::range_button(t, st, false))
                        .on_press(Message::ApplyGeoShieldProfile(
                            GeoShieldQuickProfile::Minimal
                        )),
                    space::horizontal(),
                    text("Poll:").size(self.fs(11.0)).color(theme::text_muted(light)),
                    pick_list(
                        GEOSHIELD_POLL_CHOICES,
                        Some(active_poll),
                        Message::GeoShieldPollPicked,
                    )
                    .text_size(self.fs(11.0))
                    .padding([4, 8]),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text("Target Location:")
                        .width(Length::Fixed(122.0))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    pick_list(
                        GEOSHIELD_PRESET_CHOICES,
                        Some(active_preset),
                        Message::GeoShieldPresetPicked,
                    )
                    .width(Length::Fill)
                    .text_size(self.fs(11.5)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                container(row![left_toggles, right_toggles].spacing(18).width(Length::Fill))
                    .padding(12)
                    .width(Length::Fill)
                    .style(move |t| theme::sub_card(t, opacity)),
                row![
                    checkbox(s.geoshield_bridge_enabled)
                        .label("Browser Companion Bridge")
                        .on_toggle(Message::ToggleGeoShieldBridge)
                        .text_size(self.fs(11.5)),
                    text("Port:").size(self.fs(11.0)).color(theme::text_muted(light)),
                    text_input("47821", &self.geoshield_port_input)
                        .on_input(Message::GeoShieldPortChanged)
                        .width(Length::Fixed(72.0))
                        .size(self.fs(11.5))
                        .padding([4, 8]),
                    text(bridge_hint).size(self.fs(11.0)).color(theme::text_muted(light)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                rule::horizontal(1),
                gs_actions,
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        let body: Element<'_, Message> = match self.proxy_tab {
            ProxyTab::GeoShield => scrollable(geoshield_card)
                .id(Id::new(SCROLL_PROXY_ID))
                .height(Length::Fill)
                .into(),
            ProxyTab::Routing => scrollable(routing_card)
                .id(Id::new(SCROLL_PROXY_ID))
                .height(Length::Fill)
                .into(),
        };

        column![header, body]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    // =========================================================================
    // 5. SETTINGS SECTION (Appearance & Blur + Ports + Core Manager)
    // =========================================================================

    fn view_settings_section(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let s = &self.state.settings;

        let stab = |label: &'static str, tab: SettingsTab| {
            let active = self.settings_tab == tab;
            button(text(label).size(self.fs(12.0)))
                .padding([6, 14])
                .style(move |t, st| theme::tab_button(t, st, active))
                .on_press(Message::SwitchSettingsTab(tab))
        };

        let header = row![
            column![
                text("Settings").size(self.fs(20.0)).color(theme::text_primary(light)),
                text("Appearance, frosted glass transparency, local proxy ports, and proxy core binaries")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2),
            space::horizontal(),
            stab("General & Appearance", SettingsTab::General),
            stab("Core Engine", SettingsTab::CoreEngine),
            button(text("Restart Core").size(self.fs(11.5)))
                .padding([6, 12])
                .style(|t, st| theme::action_pill(t, st, false))
                .on_press(Message::RestartCore),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let label_w = (136.0 * self.font_scale().max(1.0)).round();
        let font_size_label = if (s.font_size - s.font_size.round()).abs() < 0.05 {
            format!("{:.0} px", s.font_size)
        } else {
            format!("{:.1} px", s.font_size)
        };
        let mut font_presets = row![].spacing(4).align_y(Alignment::Center);
        for (label, preset_px) in [
            ("Small", 10.5f32),
            ("Default", DEFAULT_FONT_SIZE),
            ("Large", 14.0f32),
            ("XL", 16.0f32),
        ] {
            let active = (s.font_size - preset_px).abs() < 0.1;
            font_presets = font_presets.push(
                button(text(label).size(self.fs(11.0)))
                    .padding([3, 8])
                    .style(move |t, st| theme::range_button(t, st, active))
                    .on_press(Message::FontSizeChanged(preset_px)),
            );
        }

        let appearance_card = container(
            column![
                text("Appearance & Frosted Glass")
                    .size(self.fs(14.5))
                    .color(theme::text_primary(light)),
                row![
                    text("Theme")
                        .width(Length::Fixed(label_w))
                        .size(self.fs(12.0))
                        .color(theme::text_muted(light)),
                    pick_list(
                        &AppTheme::ALL[..],
                        Some(s.theme),
                        Message::ThemeSelected,
                    )
                    .text_size(self.fs(11.5)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    text("Font Size")
                        .width(Length::Fixed(label_w))
                        .size(self.fs(12.0))
                        .color(theme::text_muted(light)),
                    slider(
                        MIN_FONT_SIZE..=MAX_FONT_SIZE,
                        s.font_size,
                        Message::FontSizeChanged,
                    )
                    .step(0.5f32)
                    .width(Length::Fixed(220.0)),
                    text(font_size_label)
                        .size(self.fs(12.0))
                        .color(theme::text_primary(light))
                        .width(Length::Fixed((56.0 * self.font_scale().max(1.0)).round())),
                    font_presets,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    text("Window Opacity")
                        .width(Length::Fixed(label_w))
                        .size(self.fs(12.0))
                        .color(theme::text_muted(light)),
                    slider(
                        0.45f32..=1.0f32,
                        s.window_opacity,
                        Message::WindowOpacityChanged,
                    )
                    .step(0.01f32)
                    .width(Length::Fixed(220.0)),
                    text(format!("{:.0}%", (s.window_opacity * 100.0).round()))
                        .size(self.fs(12.0))
                        .color(theme::text_primary(light))
                        .width(Length::Fixed((56.0 * self.font_scale().max(1.0)).round())),
                    text("Native Wayland / X11 / Windows transparency")
                        .size(self.fs(11.0))
                        .color(theme::text_muted(light)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    column![
                        text("Background Blur (Frosted Glass)")
                            .size(self.fs(12.5))
                            .color(theme::text_primary(light)),
                        text("Native compositor blur behind transparent windows (KDE KWin Wayland, X11, Windows DWM)")
                            .size(self.fs(11.0))
                            .color(theme::text_muted(light)),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(pill_switch(s.window_blur, light))
                        .padding(0)
                        .style(theme::transparent_button)
                        .on_press(Message::ToggleWindowBlur(!s.window_blur)),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        let net_label_w = (112.0 * self.font_scale().max(1.0)).round();
        let net_label_w2 = (104.0 * self.font_scale().max(1.0)).round();
        let network_card = container(
            column![
                text("Local Inbounds & Logging")
                    .size(self.fs(14.5))
                    .color(theme::text_primary(light)),
                row![
                    text("SOCKS5 Port")
                        .width(Length::Fixed(net_label_w))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("1080", &self.socks_port_input)
                        .on_input(Message::SocksPortChanged)
                        .width(Length::Fixed(96.0))
                        .size(self.fs(11.5))
                        .padding([5, 8]),
                    space::horizontal().width(Length::Fixed(14.0)),
                    text("HTTP / Mixed")
                        .width(Length::Fixed(net_label_w2))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("8080", &self.http_port_input)
                        .on_input(Message::HttpPortChanged)
                        .width(Length::Fixed(96.0))
                        .size(self.fs(11.5))
                        .padding([5, 8]),
                    space::horizontal().width(Length::Fixed(14.0)),
                    text("Log Level")
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    pick_list(
                        &LOG_LEVELS[..],
                        LOG_LEVELS
                            .iter()
                            .copied()
                            .find(|l| *l == s.log_level),
                        |v: &str| Message::LogLevelSelected(v.to_string()),
                    )
                    .text_size(self.fs(11.5)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    column![
                        text("Allow LAN Connections (0.0.0.0)")
                            .size(self.fs(12.5))
                            .color(theme::text_primary(light)),
                        text("Share local SOCKS5/HTTP proxy ports with other devices on your network")
                            .size(self.fs(11.0))
                            .color(theme::text_muted(light)),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(pill_switch(s.allow_lan, light))
                        .padding(0)
                        .style(theme::transparent_button)
                        .on_press(Message::ToggleAllowLan(!s.allow_lan)),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Real-Delay URL")
                        .width(Length::Fixed(net_label_w))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("https://www.gstatic.com/generate_204", &s.diag_url)
                        .on_input(Message::DiagUrlChanged)
                        .size(self.fs(11.5))
                        .padding([5, 8]),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text("WS Echo URL")
                        .width(Length::Fixed(net_label_w))
                        .size(self.fs(11.5))
                        .color(theme::text_muted(light)),
                    text_input("wss://echo.websocket.org/", &s.ws_url)
                        .on_input(Message::WsUrlChanged)
                        .size(self.fs(11.5))
                        .padding([5, 8]),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        let core_card = container(
            column![
                text("Proxy Core Engine")
                    .size(self.fs(14.5))
                    .color(theme::text_primary(light)),
                text("Select, download from GitHub Releases, or browse for your proxy core binary. Pure-Rust rcore is recommended.")
                    .size(self.fs(11.0))
                    .color(theme::text_muted(light)),
                self.view_core_cards(),
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |t| theme::card(t, opacity));

        let body: Element<'_, Message> = match self.settings_tab {
            SettingsTab::General => scrollable(
                column![appearance_card, network_card]
                    .spacing(12)
                    .width(Length::Fill),
            )
            .id(Id::new(SCROLL_SETTINGS_GENERAL_ID))
            .height(Length::Fill)
            .into(),
            SettingsTab::CoreEngine => scrollable(core_card)
                .id(Id::new(SCROLL_SETTINGS_CORE_ID))
                .height(Length::Fill)
                .into(),
        };

        column![header, body]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_core_cards(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let opacity = self.state.settings.window_opacity;
        let choices = [
            (
                CoreEngine::Rcore,
                "Recommended",
                "100% pure-Rust core: VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, SlipNet (DNSTT/NoizDNS/Slipstream), dual-stack TUN, GeoShield, and diagnostics.",
                "Auto-detect rcore in cores/ folder or PATH",
            ),
            (
                CoreEngine::SingBox,
                "Compatible",
                "Upstream sing-box core: shares sing-box 1.11/1.12+ JSON configs, System TUN, and .srs rule-sets.",
                "Auto-detect sing-box in cores/ folder or PATH",
            ),
            (
                CoreEngine::Xray,
                "Compatible",
                "Xray-core: runs VLESS, VMess, Trojan, and Shadowsocks profiles over SOCKS5 & HTTP System Proxy.",
                "Auto-detect xray in cores/ folder or PATH",
            ),
        ];

        let mut cards = column![].spacing(10);
        for (engine, badge, desc, placeholder) in choices {
            let selected = self.state.settings.core == engine;
            let downloading = self.downloading_cores.contains(&engine_key(engine));
            let path_val = self.state.settings.custom_path_for(engine);
            let ver_str = self.core_status(engine);
            let missing =
                ver_str.starts_with("Not found") || ver_str.starts_with("Download failed");

            let card = container(
                column![
                    row![
                        text(engine.short_label())
                            .size(self.fs(13.5))
                            .color(theme::text_primary(light)),
                        text(format!(" • {badge}"))
                            .size(self.fs(11.0))
                            .color(if engine == CoreEngine::Rcore {
                                theme::success(light)
                            } else {
                                theme::text_muted(light)
                            }),
                        space::horizontal(),
                        text(ver_str).size(self.fs(11.0)).color(if downloading {
                            theme::inbound(light)
                        } else if missing {
                            theme::danger(light)
                        } else {
                            theme::success(light)
                        }),
                        button(
                            text(if downloading {
                                "Downloading..."
                            } else {
                                "⬇ Download"
                            })
                            .size(self.fs(11.0)),
                        )
                        .padding([4, 10])
                        .style(|t, s| theme::range_button(t, s, true))
                        .on_press(Message::DownloadCore(engine)),
                        button(text(if selected { "Active ✓" } else { "Use Core" }).size(self.fs(11.0)))
                            .padding([4, 10])
                            .style(move |t, s| theme::action_pill(t, s, selected))
                            .on_press(Message::CoreSelected(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(desc).size(self.fs(11.0)).color(theme::text_muted(light)),
                    row![
                        text("Binary:")
                            .size(self.fs(11.0))
                            .color(theme::text_muted(light)),
                        text_input(placeholder, path_val)
                            .on_input(move |v| Message::CorePathChanged(engine, v))
                            .size(self.fs(11.0))
                            .padding([4, 8]),
                        button(text("Browse...").size(self.fs(11.0)))
                            .padding([4, 10])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::BrowseCoreBinary(engine)),
                        button(text("Check").size(self.fs(11.0)))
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
                    theme::sub_card(t, opacity)
                }
            });
            cards = cards.push(card);
        }
        cards.into()
    }

    // =========================================================================
    // Floating Context Menus & Modals
    // =========================================================================

    fn menu_row_btn<'a>(
        &self,
        label: &'a str,
        shortcut: &'a str,
        msg: Message,
        danger: bool,
    ) -> Element<'a, Message> {
        button(
            row![
                text(label).size(self.fs(11.5)),
                space::horizontal(),
                text(shortcut)
                    .size(self.fs(10.0))
                    .color(Color::from_rgb(0.55, 0.54, 0.52)),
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

    fn view_context_menu_overlay(&self, pid: u64, pos: Point) -> Element<'_, Message> {
        let menu_scale = self.font_scale().max(1.0);
        let menu_w = (252.0 * menu_scale).round();
        let menu_h = (520.0 * menu_scale).round();
        let left = pos
            .x
            .clamp(8.0, (self.window_size.width - menu_w - 12.0).max(8.0));
        let top = pos
            .y
            .clamp(12.0, (self.window_size.height - menu_h - 12.0).max(12.0));

        let multi = self.selected_profile_ids.len() > 1 && self.selected_profile_ids.contains(&pid);
        let del_label = if multi {
            "Delete Selected Profiles"
        } else {
            "Delete Profile"
        };

        let items = column![
            self.menu_row_btn("▶ Connect", "Enter", Message::ConnectProfile(pid), false),
            self.menu_row_btn("■ Disconnect", "", Message::StopCore, false),
            self.menu_row_btn("✎ Edit Config", "Ctrl+E", Message::OpenEditProfile(pid), false),
            rule::horizontal(1),
            self.menu_row_btn("Select All", "Ctrl+A", Message::SelectAllProfiles, false),
            rule::horizontal(1),
            self.menu_row_btn("Real-Delay Test", "F5", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::RealDelay), false),
            self.menu_row_btn("WebSocket (WS) Test", "F6", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Ws), false),
            self.menu_row_btn("TCPing Test", "", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Tcping), false),
            self.menu_row_btn("ICMP Ping Test", "", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Ping), false),
            self.menu_row_btn("Packet Loss Test", "", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Loss), false),
            self.menu_row_btn("Full Diagnostics (All)", "", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::All), false),
            self.menu_row_btn("Inspect Info", "", Message::RunDiagnosticOnProfile(pid, DiagnosticKind::Info), false),
            rule::horizontal(1),
            self.menu_row_btn("Check Exit IP & Unlocks", "", Message::CheckExitAndUnlocks, false),
            self.menu_row_btn("Run Speed Test", "", Message::RunSpeedTest, false),
            rule::horizontal(1),
            self.menu_row_btn("Show / Export QR Code", "", Message::ShowProfileQr(pid), false),
            self.menu_row_btn("Copy Share Link(s)", "Ctrl+C", Message::CopyProfileLink(pid), false),
            self.menu_row_btn(del_label, "Del", Message::DeleteProfile(pid), true),
        ]
        .spacing(1);

        let popup = opaque(
            container(items)
                .padding(6)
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

    fn view_group_menu_overlay<'a>(&'a self, group_name: &'a str, pos: Point) -> Element<'a, Message> {
        let menu_scale = self.font_scale().max(1.0);
        let menu_w = (248.0 * menu_scale).round();
        let menu_h = (360.0 * menu_scale).round();
        let left = pos
            .x
            .clamp(8.0, (self.window_size.width - menu_w - 12.0).max(8.0));
        let top = pos
            .y
            .clamp(12.0, (self.window_size.height - menu_h - 12.0).max(12.0));

        let sub_entry = self
            .state
            .subscriptions
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == group_name);

        let mut items = column![].spacing(1);
        if let Some((idx, sub)) = sub_entry {
            let has_url = is_http_subscription_url(&sub.url);
            if has_url {
                items = items.push(self.menu_row_btn(
                    "↻ Update Subscription",
                    "Ctrl+U",
                    Message::UpdateSubscription(idx),
                    false,
                ));
            }
            items = items.push(self.menu_row_btn(
                "✎ Rename / Edit Group",
                "",
                Message::EditGroupFromMenu(idx),
                false,
            ));
            if has_url {
                items = items.push(self.menu_row_btn(
                    "Show Subscription QR",
                    "",
                    Message::ShowSubscriptionQr(idx),
                    false,
                ));
                items = items.push(self.menu_row_btn(
                    "Copy Subscription URL",
                    "",
                    Message::CopySubscriptionUrl(idx),
                    false,
                ));
            }
            items = items.push(rule::horizontal(1));
        }

        items = items
            .push(self.menu_row_btn(
                "Real-Delay Test Group",
                "Ctrl+Shift+G",
                Message::TestGroup(DiagnosticKind::RealDelay),
                false,
            ))
            .push(self.menu_row_btn(
                "WebSocket (WS) Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Ws),
                false,
            ))
            .push(self.menu_row_btn(
                "TCPing Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Tcping),
                false,
            ))
            .push(self.menu_row_btn(
                "Packet Loss Test Group",
                "",
                Message::TestGroup(DiagnosticKind::Loss),
                false,
            ))
            .push(self.menu_row_btn(
                "Clear Group Test Results",
                "Ctrl+Shift+C",
                Message::ClearGroupTestResults,
                false,
            ))
            .push(rule::horizontal(1))
            .push(self.menu_row_btn(
                "+ Add Config / Subscription",
                "Ctrl+N",
                Message::ToggleAddDrawer,
                false,
            ))
            .push(self.menu_row_btn(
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
                .padding(6)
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

    fn view_modal_overlay(&self, modal: Modal) -> Element<'_, Message> {
        let content: Element<'_, Message> = match modal {
            Modal::FirstRunSetup => self.view_first_run_modal(),
            Modal::QrCode => self.view_qr_modal(),
            Modal::EditProfile => self.view_edit_profile_modal(),
        };

        let max_w = if modal == Modal::EditProfile { 780.0 } else { 820.0 };
        let card = opaque(
            container(content)
                .padding(20)
                .max_width(max_w)
                .width(Length::Fill)
                .style(theme::modal_card),
        );

        let backdrop = container(card)
            .padding(28)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(theme::modal_backdrop);

        if modal == Modal::FirstRunSetup || modal == Modal::EditProfile {
            backdrop.into()
        } else {
            mouse_area(backdrop).on_press(Message::CloseModal).into()
        }
    }

    fn editor_field_box<'a>(
        &self,
        label: &'static str,
        placeholder: &'static str,
        val: &'a str,
        field: EditorField,
    ) -> Element<'a, Message> {
        let light = self.is_light();
        column![
            text(label).size(self.fs(10.5)).color(theme::text_muted(light)),
            text_input(placeholder, val)
                .on_input(move |s| Message::EditProfileField(field, s))
                .size(self.fs(11.5))
                .padding([5, 9])
                .width(Length::Fill),
        ]
        .spacing(3)
        .width(Length::Fill)
        .into()
    }

    fn view_edit_profile_modal(&self) -> Element<'_, Message> {
        let light = self.is_light();
        let Some(ref ed) = self.profile_editor else {
            return text("No profile open for editing").into();
        };
        let is_new = ed.profile_id == 0;
        let is_running_this =
            !is_new && self.runtime.is_running() && self.running_profile_id == Some(ed.profile_id);
        let is_fields_tab = self.editor_tab == EditorTab::Fields;
        let is_raw_tab = self.editor_tab == EditorTab::Raw;

        let header_title = if is_new {
            format!("+ New Config — {}", ed.protocol.label())
        } else {
            format!("✎ Edit Config — {}", ed.protocol.label())
        };
        let header_sub = if is_new {
            "Enter your DNC server parameters below (saved as a shareable dnc:// config)."
        } else {
            "Modify any protocol field below or switch to Raw Link / sing-box JSON."
        };

        let header = row![
            column![
                text(header_title)
                    .size(self.fs(15.5))
                    .color(theme::text_primary(light)),
                text(header_sub)
                    .size(self.fs(10.5))
                    .color(theme::text_muted(light)),
            ]
            .spacing(2),
            space::horizontal(),
            button(text("Fields").size(self.fs(11.0)))
                .padding([5, 12])
                .style(move |t, s| theme::tab_button(t, s, is_fields_tab))
                .on_press(Message::EditProfileTab(EditorTab::Fields)),
            button(text("Raw Link / JSON").size(self.fs(11.0)))
                .padding([5, 12])
                .style(move |t, s| theme::tab_button(t, s, is_raw_tab))
                .on_press(Message::EditProfileTab(EditorTab::Raw)),
            button(text("×").size(self.fs(14.0)))
                .padding([2, 8])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CloseModal),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let body: Element<'_, Message> = if is_raw_tab {
            let tools = row![
                self.editor_field_box("Name", "Profile name", &ed.name, EditorField::Name),
                self.editor_field_box("Group", "Group name", &ed.group, EditorField::Group),
            ]
            .spacing(10);

            let raw_btns = row![
                button(text("↻ Sync from Fields").size(self.fs(11.0)))
                    .padding([5, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::EditProfileSyncRaw),
                button(text("{ } Convert to sing-box JSON").size(self.fs(11.0)))
                    .padding([5, 10])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::EditProfileConvertJson),
                space::horizontal(),
                text("Supports share links or full sing-box JSON")
                    .size(self.fs(10.5))
                    .color(theme::text_muted(light)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            column![
                tools,
                raw_btns,
                text_editor(&self.editor_raw_content)
                    .on_action(Message::EditProfileRawAction)
                    .height(Length::Fixed(310.0))
                    .size(self.fs(11.5)),
            ]
            .spacing(8)
            .into()
        } else {
            let mut form = column![
                row![
                    self.editor_field_box("Name / Remark", "Profile display name", &ed.name, EditorField::Name),
                    self.editor_field_box("Group", "Default", &ed.group, EditorField::Group),
                ]
                .spacing(10),
            ]
            .spacing(9);

            match ed.protocol {
                EditorProtocol::Vless => {
                    let net_opts = vec!["tcp", "ws", "grpc", "httpupgrade"];
                    let cur_net = net_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.network))
                        .unwrap_or("tcp");
                    let sec_opts = vec!["none", "tls", "reality"];
                    let cur_sec = sec_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.security))
                        .unwrap_or("none");

                    form = form
                        .push(
                            row![
                                self.editor_field_box("Server Address", "proxy.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "443", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("UUID", "00000000-0000-4000-8000-000000000001", &ed.uuid, EditorField::Uuid),
                                self.editor_field_box("Flow (optional)", "xtls-rprx-vision", &ed.flow, EditorField::Flow),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                column![
                                    text("Network / Transport").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(net_opts, Some(cur_net), |s| {
                                        Message::EditProfileField(EditorField::Network, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                                column![
                                    text("Security").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(sec_opts, Some(cur_sec), |s| {
                                        Message::EditProfileField(EditorField::Security, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("Host (WS / HTTPUpgrade)", "cdn.example.com", &ed.host, EditorField::Host),
                                self.editor_field_box("Path / gRPC Service Name", "/ws", &ed.path, EditorField::Path),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("TLS / REALITY SNI", "www.example.com", &ed.sni, EditorField::Sni),
                                self.editor_field_box("ALPN (comma-separated)", "h2,http/1.1", &ed.alpn, EditorField::Alpn),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("uTLS Fingerprint", "chrome / firefox", &ed.fingerprint, EditorField::Fingerprint),
                                container(
                                    checkbox(ed.allow_insecure)
                                        .label("Allow Insecure TLS")
                                        .on_toggle(|v| Message::EditProfileBool(EditorBoolField::AllowInsecure, v))
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        );
                    if cur_sec == "reality" {
                        form = form.push(
                            row![
                                self.editor_field_box("REALITY Public Key (pbk)", "Base64url X25519 pubkey", &ed.public_key, EditorField::PublicKey),
                                self.editor_field_box("REALITY Short ID (sid)", "hex short id", &ed.short_id, EditorField::ShortId),
                            ]
                            .spacing(10),
                        );
                    }
                }
                EditorProtocol::Vmess => {
                    let net_opts = vec!["tcp", "ws", "grpc", "httpupgrade"];
                    let cur_net = net_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.network))
                        .unwrap_or("tcp");
                    let sec_opts = vec!["none", "tls"];
                    let cur_sec = if ed.security.eq_ignore_ascii_case("tls") { "tls" } else { "none" };
                    form = form
                        .push(
                            row![
                                self.editor_field_box("Server Address", "proxy.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "443", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("UUID", "00000000-0000-4000-8000-000000000001", &ed.uuid, EditorField::Uuid),
                                self.editor_field_box("Cipher / Security", "auto / aes-128-gcm", &ed.method, EditorField::Method),
                                container(self.editor_field_box("Alter ID", "0", &ed.alter_id, EditorField::AlterId))
                                    .width(Length::Fixed(85.0)),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                column![
                                    text("Network").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(net_opts, Some(cur_net), |s| {
                                        Message::EditProfileField(EditorField::Network, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                                column![
                                    text("TLS").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(sec_opts, Some(cur_sec), |s| {
                                        Message::EditProfileField(EditorField::Security, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("Host", "cdn.example.com", &ed.host, EditorField::Host),
                                self.editor_field_box("Path", "/vmess", &ed.path, EditorField::Path),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("SNI", "cdn.example.com", &ed.sni, EditorField::Sni),
                                self.editor_field_box("ALPN", "h2,http/1.1", &ed.alpn, EditorField::Alpn),
                            ]
                            .spacing(10),
                        );
                }
                EditorProtocol::Trojan => {
                    let net_opts = vec!["tcp", "ws", "grpc", "httpupgrade"];
                    let cur_net = net_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.network))
                        .unwrap_or("tcp");
                    let sec_opts = vec!["tls", "reality", "none"];
                    let cur_sec = sec_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.security))
                        .unwrap_or("tls");
                    form = form
                        .push(
                            row![
                                self.editor_field_box("Server Address", "trojan.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "443", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box("Password", "Trojan password", &ed.password, EditorField::Password))
                        .push(
                            row![
                                column![
                                    text("Network").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(net_opts, Some(cur_net), |s| {
                                        Message::EditProfileField(EditorField::Network, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                                column![
                                    text("Security").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(sec_opts, Some(cur_sec), |s| {
                                        Message::EditProfileField(EditorField::Security, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("Host", "cdn.example.com", &ed.host, EditorField::Host),
                                self.editor_field_box("Path / Service Name", "/trojan", &ed.path, EditorField::Path),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("SNI", "trojan.example.com", &ed.sni, EditorField::Sni),
                                self.editor_field_box("ALPN", "h2,http/1.1", &ed.alpn, EditorField::Alpn),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("uTLS Fingerprint", "chrome", &ed.fingerprint, EditorField::Fingerprint),
                                container(
                                    checkbox(ed.allow_insecure)
                                        .label("Allow Insecure TLS")
                                        .on_toggle(|v| Message::EditProfileBool(EditorBoolField::AllowInsecure, v))
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        );
                    if cur_sec == "reality" {
                        form = form.push(
                            row![
                                self.editor_field_box("REALITY Public Key", "pbk", &ed.public_key, EditorField::PublicKey),
                                self.editor_field_box("REALITY Short ID", "sid", &ed.short_id, EditorField::ShortId),
                            ]
                            .spacing(10),
                        );
                    }
                }
                EditorProtocol::Shadowsocks => {
                    form = form
                        .push(
                            row![
                                self.editor_field_box("Server Address", "ss.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "8388", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box(
                            "Method / Cipher",
                            "2022-blake3-aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305",
                            &ed.method,
                            EditorField::Method,
                        ))
                        .push(self.editor_field_box("Password / PSK", "password or base64 PSK", &ed.password, EditorField::Password));
                }
                EditorProtocol::WireGuard => {
                    form = form
                        .push(
                            row![
                                self.editor_field_box("Endpoint Address", "wg.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "51820", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box("Private Key (Base64)", "WireGuard client private key", &ed.private_key, EditorField::PrivateKey))
                        .push(self.editor_field_box("Peer Public Key (Base64)", "WireGuard server public key", &ed.public_key, EditorField::PublicKey))
                        .push(self.editor_field_box("Pre-Shared Key (optional)", "Optional Base64 PSK", &ed.pre_shared_key, EditorField::PreSharedKey))
                        .push(self.editor_field_box("Local Address(es) (comma-separated)", "172.16.0.2/32, fd01::2/128", &ed.local_address, EditorField::LocalAddress))
                        .push(
                            row![
                                self.editor_field_box("Reserved (WARP 3 bytes)", "0,0,0", &ed.reserved, EditorField::Reserved),
                                container(self.editor_field_box("MTU", "1408", &ed.mtu, EditorField::Mtu))
                                    .width(Length::Fixed(100.0)),
                                container(self.editor_field_box("Keepalive (s)", "25", &ed.keepalive, EditorField::Keepalive))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        );
                }
                EditorProtocol::Hysteria2 => {
                    form = form
                        .push(
                            row![
                                self.editor_field_box("Server Address", "hy2.example.com", &ed.address, EditorField::Address),
                                container(self.editor_field_box("Port", "443", &ed.port, EditorField::Port))
                                    .width(Length::Fixed(110.0)),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box("Password / Auth", "Hysteria2 auth password", &ed.password, EditorField::Password))
                        .push(
                            row![
                                self.editor_field_box("TLS SNI", "hy2.example.com", &ed.sni, EditorField::Sni),
                                container(
                                    checkbox(ed.allow_insecure)
                                        .label("Allow Insecure TLS")
                                        .on_toggle(|v| Message::EditProfileBool(EditorBoolField::AllowInsecure, v))
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box("Obfs Salamander Password (optional)", "Leave empty for none", &ed.obfs_password, EditorField::ObfsPassword))
                        .push(
                            row![
                                self.editor_field_box("Up Mbps (optional)", "0 = auto", &ed.up_mbps, EditorField::UpMbps),
                                self.editor_field_box("Down Mbps (optional)", "0 = auto", &ed.down_mbps, EditorField::DownMbps),
                            ]
                            .spacing(10),
                        );
                }
                EditorProtocol::Dnstt => {
                    let bk_opts = vec!["socks", "raw"];
                    let cur_bk = if ed.backend.eq_ignore_ascii_case("raw") { "raw" } else { "socks" };
                    form = form
                        .push(self.editor_field_box("Tunnel Domain", "t.example.com", &ed.address, EditorField::Address))
                        .push(self.editor_field_box("Noise Public Key (64 hex chars)", "0123456789abcdef...", &ed.public_key, EditorField::PublicKey))
                        .push(self.editor_field_box(
                            "DNS Resolvers (comma-separated; prefix tcp:// for DNS-over-TCP)",
                            "tcp://208.67.222.222:53, 9.9.9.10:53",
                            &ed.resolvers,
                            EditorField::Resolvers,
                        ))
                        .push(
                            row![
                                self.editor_field_box("DoH URL (optional)", "https://dns.google/dns-query", &ed.doh, EditorField::Doh),
                                self.editor_field_box("DoT Server (optional)", "tls://1.1.1.1:853", &ed.dot, EditorField::Dot),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("SOCKS5 Username (optional)", "Remote tunnel SOCKS user", &ed.username, EditorField::Username),
                                self.editor_field_box("SOCKS5 Password (optional)", "Remote tunnel SOCKS pass", &ed.password, EditorField::Password),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                column![
                                    text("Backend").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(bk_opts, Some(cur_bk), |s| {
                                        Message::EditProfileField(EditorField::Backend, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fixed(120.0)),
                                container(self.editor_field_box("ClientID Size", "8 (or 2 for native VayDNS)", &ed.client_id_size, EditorField::ClientIdSize))
                                    .width(Length::Fixed(130.0)),
                                container(self.editor_field_box("MTU (optional)", "auto", &ed.mtu, EditorField::Mtu))
                                    .width(Length::Fixed(110.0)),
                                container(
                                    checkbox(ed.noiz)
                                        .label("NoizDNS Stealth")
                                        .on_toggle(|v| Message::EditProfileBool(EditorBoolField::Noiz, v))
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        );
                }
                EditorProtocol::Slipstream => {
                    let bk_opts = vec!["socks", "raw"];
                    let cur_bk = if ed.backend.eq_ignore_ascii_case("raw") { "raw" } else { "socks" };
                    form = form
                        .push(self.editor_field_box("Tunnel Domain", "s.example.com", &ed.address, EditorField::Address))
                        .push(self.editor_field_box(
                            "DNS Resolvers (comma-separated; UDP or tcp://)",
                            "208.67.222.222:53, 9.9.9.10:53",
                            &ed.resolvers,
                            EditorField::Resolvers,
                        ))
                        .push(
                            row![
                                self.editor_field_box("DoH URL (optional)", "https://dns.google/dns-query", &ed.doh, EditorField::Doh),
                                self.editor_field_box("DoT Server (optional)", "tls://1.1.1.1:853", &ed.dot, EditorField::Dot),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("SOCKS5 Username (optional)", "Remote tunnel SOCKS user", &ed.username, EditorField::Username),
                                self.editor_field_box("SOCKS5 Password (optional)", "Remote tunnel SOCKS pass", &ed.password, EditorField::Password),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                self.editor_field_box("TLS SNI (optional)", "s.example.com", &ed.sni, EditorField::Sni),
                                column![
                                    text("Backend").size(self.fs(10.5)).color(theme::text_muted(light)),
                                    pick_list(bk_opts, Some(cur_bk), |s| {
                                        Message::EditProfileField(EditorField::Backend, s.to_string())
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fixed(120.0)),
                                container(
                                    checkbox(ed.allow_insecure)
                                        .label("Allow Insecure")
                                        .on_toggle(|v| Message::EditProfileBool(EditorBoolField::AllowInsecure, v))
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fixed(150.0)),
                            ]
                            .spacing(10),
                        );
                }
                EditorProtocol::Dnc => {
                    let car_opts = vec!["txt", "txt-ascii", "aaaa", "a"];
                    let cur_car = car_opts
                        .iter()
                        .copied()
                        .find(|x| x.eq_ignore_ascii_case(&ed.dnc_carrier))
                        .unwrap_or("txt");
                    form = form
                        .push(self.editor_field_box(
                            "Delegated Domain(s) (-d, comma-separated)",
                            "t.example.com (or t1.example.com, t2.example.com)",
                            &ed.address,
                            EditorField::Address,
                        ))
                        .push(self.editor_field_box(
                            "Server Public Key (-p, 64 hex chars)",
                            "0123456789abcdef...",
                            &ed.public_key,
                            EditorField::PublicKey,
                        ))
                        .push(self.editor_field_box(
                            "Recursive UDP Resolvers (-r, comma-separated)",
                            "8.8.8.8:53, 1.1.1.1:53",
                            &ed.resolvers,
                            EditorField::Resolvers,
                        ))
                        .push(
                            row![
                                self.editor_field_box(
                                    "Direct UDP Server (--direct, optional, Base62)",
                                    "203.0.113.10:53",
                                    &ed.dnc_direct,
                                    EditorField::DncDirect,
                                ),
                                self.editor_field_box(
                                    "TCP/53 Resolver (--tcp-resolver, optional)",
                                    "1.1.1.1:53",
                                    &ed.dnc_tcp_resolver,
                                    EditorField::DncTcpResolver,
                                ),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box(
                            "Pre-Shared Key (--psk, optional 64 hex chars)",
                            "Leave empty if server has no PSK",
                            &ed.pre_shared_key,
                            EditorField::PreSharedKey,
                        ))
                        .push(
                            row![
                                column![
                                    text("Downstream Carrier (--carrier)")
                                        .size(self.fs(10.5))
                                        .color(theme::text_muted(light)),
                                    pick_list(car_opts, Some(cur_car), |s| {
                                        Message::EditProfileField(
                                            EditorField::DncCarrier,
                                            s.to_string(),
                                        )
                                    })
                                    .text_size(self.fs(11.5))
                                    .padding([5, 9])
                                    .width(Length::Fill),
                                ]
                                .spacing(3)
                                .width(Length::Fixed(160.0)),
                                container(
                                    checkbox(ed.dnc_stealth)
                                        .label("Stealth Labels (--stealth)")
                                        .on_toggle(|v| {
                                            Message::EditProfileBool(EditorBoolField::DncStealth, v)
                                        })
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                                container(
                                    checkbox(ed.dnc_full_tag)
                                        .label("Full 16B Tag (--full-tag)")
                                        .on_toggle(|v| {
                                            Message::EditProfileBool(EditorBoolField::DncFullTag, v)
                                        })
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fill),
                            ]
                            .spacing(10),
                        )
                        .push(
                            row![
                                container(
                                    checkbox(ed.dnc_hunt)
                                        .label("Hunt Resolvers (--hunt)")
                                        .on_toggle(|v| {
                                            Message::EditProfileBool(EditorBoolField::DncHunt, v)
                                        })
                                        .size(16.0)
                                        .text_size(self.fs(11.5)),
                                )
                                .padding(Padding { top: 18.0, right: 0.0, bottom: 0.0, left: 0.0 })
                                .width(Length::Fixed(190.0)),
                                container(self.editor_field_box(
                                    "Hunter Rate (--pps)",
                                    "300",
                                    &ed.dnc_pps,
                                    EditorField::DncPps,
                                ))
                                .width(Length::Fixed(120.0)),
                                self.editor_field_box(
                                    "Resolver Cache File (--cache, optional)",
                                    "resolvers.txt",
                                    &ed.dnc_cache,
                                    EditorField::DncCache,
                                ),
                            ]
                            .spacing(10),
                        )
                        .push(self.editor_field_box(
                            "Scan IPv4 CIDRs (--scan, optional comma-separated)",
                            "1.1.1.0/24, 8.8.8.0/24 (auto-enables Hunt mode)",
                            &ed.dnc_scan,
                            EditorField::DncScan,
                        ));
                }
                EditorProtocol::Tor => {
                    form = form
                        .push(
                            text("Tor Bridge Lines (one per line: `webtunnel [2001:db8:...]:443 <40-hex-fp> url=https://...` or direct `<ip>:<port> <fp>`; leave empty for direct Tor)")
                                .size(self.fs(10.5))
                                .color(theme::text_muted(light)),
                        )
                        .push(
                            text_editor(&self.editor_tor_bridges_content)
                                .on_action(Message::EditProfileTorBridges)
                                .height(Length::Fixed(270.0))
                                .size(self.fs(11.5)),
                        );
                }
                EditorProtocol::CustomJson => {
                    form = form.push(
                        text("This profile uses a custom JSON structure — switch to the 'Raw Link / JSON' tab above to edit it directly.")
                            .size(self.fs(11.5))
                            .color(theme::text_muted(light)),
                    );
                }
            }

            scrollable(container(form).padding(Padding { top: 2.0, right: 8.0, bottom: 4.0, left: 0.0 }))
                .height(Length::Fixed(395.0))
                .into()
        };

        let mut modal_col = column![header, rule::horizontal(1), body].spacing(10);
        if let Some(ref err) = self.editor_error {
            modal_col = modal_col.push(
                text(err.as_str())
                    .size(self.fs(11.5))
                    .color(theme::danger(light)),
            );
        }

        let footer = row![
            button(text("Cancel").size(self.fs(11.5)))
                .padding([6, 14])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CloseModal),
            space::horizontal(),
            button(text(if is_new { "Add Profile" } else { "Save" }).size(self.fs(11.5)))
                .padding([6, 16])
                .style(move |t, s| theme::action_pill(t, s, !is_running_this))
                .on_press(Message::SaveEditProfile(false)),
            button(
                text(if is_new {
                    "Add & Connect"
                } else if is_running_this {
                    "Save & Reconnect"
                } else {
                    "Save & Connect"
                })
                .size(self.fs(11.5)),
            )
            .padding([6, 16])
            .style(move |t, s| theme::action_pill(t, s, is_running_this))
            .on_press(Message::SaveEditProfile(true)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        modal_col.push(rule::horizontal(1)).push(footer).into()
    }

    fn view_first_run_modal(&self) -> Element<'_, Message> {
        let light = self.is_light();
        column![
            text("Welcome to rcore — Select Your Proxy Core")
                .size(self.fs(17.0))
                .color(theme::text_primary(light)),
            text("Download the latest binary directly from GitHub Releases, or click Browse... to select a local executable. We recommend pure-Rust rcore.")
                .size(self.fs(11.5))
                .color(theme::text_muted(light)),
            rule::horizontal(1),
            scrollable(self.view_core_cards())
                .id(Id::new(SCROLL_CORES_MODAL_ID))
                .height(Length::Fixed(370.0)),
            row![
                space::horizontal(),
                button(
                    text(format!(
                        "Continue with {} →",
                        self.state.settings.core.short_label()
                    ))
                    .size(self.fs(12.5)),
                )
                .padding([8, 18])
                .style(|t, s| theme::action_pill(t, s, true))
                .on_press(Message::FinishFirstRunSetup),
            ]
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
        let light = self.is_light();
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
            container(text(err).size(self.fs(12.0)).color(theme::danger(light)))
                .padding(20)
                .center_x(Length::Fill)
                .into()
        };

        let mut footer = row![
            button(text("Copy Share Link").size(self.fs(11.5)))
                .padding([6, 12])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CopyQrPayload),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if self.qr_modal_matrix.is_some() {
            footer = footer.push(
                button(text("Export PNG...").size(self.fs(11.5)))
                    .padding([6, 14])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::ExportQrPng),
            );
        }
        footer = footer.push(
            button(text("Close").size(self.fs(11.5)))
                .padding([6, 14])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CloseModal),
        );

        column![
            row![
                text(format!("QR Code — {}", self.qr_modal_title))
                    .size(self.fs(15.5))
                    .color(theme::text_primary(light)),
                space::horizontal(),
                button(text("×").size(self.fs(14.0)))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1),
            body,
            text(truncate_middle(&self.qr_modal_payload, 86))
                .size(self.fs(11.0))
                .color(theme::text_muted(light)),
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

fn collect_filtered_log_lines(
    entries: &[LogEntry],
    filter: LogFilter,
    configured_level: &str,
) -> Vec<String> {
    let hide_debug_in_all = matches!(configured_level.trim(), "" | "info");
    let matching: Vec<String> = entries
        .iter()
        .filter(|entry| match filter {
            LogFilter::All => !(hide_debug_in_all && entry.level == LogLevelTag::Debug),
            LogFilter::Info => entry.level == LogLevelTag::Info,
            LogFilter::Warn => entry.level == LogLevelTag::Warn,
            LogFilter::Error => entry.level == LogLevelTag::Error,
            LogFilter::Debug => entry.level == LogLevelTag::Debug,
        })
        .flat_map(|e| {
            let mut lines: Vec<String> = e
                .text
                .lines()
                .map(|l| l.trim_end_matches('\r').to_string())
                .collect();
            if lines.is_empty() {
                lines.push(String::new());
            }
            lines
        })
        .collect();

    if matching.is_empty() && filter == LogFilter::Debug {
        if matches!(configured_level.trim(), "warn" | "error" | "off") {
            return vec![format!(
                "No debug logs captured (Log Level is set to '{configured_level}' — switch Level to 'debug' or 'trace' above to capture core debug logs)."
            )];
        }
        return vec![
            "No debug logs captured yet — start a profile to capture live core & GUI debug logs."
                .to_string(),
        ];
    }

    matching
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
        return ("∞".into(), Color::from_rgb(0.62, 0.61, 0.58));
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
                Color::from_rgb(0.95, 0.70, 0.30)
            } else {
                Color::from_rgb(0.62, 0.61, 0.58)
            };
            (format!("{days}d left ({date})"), color)
        } else {
            (
                format!("{hours}h left ({date})"),
                Color::from_rgb(0.95, 0.70, 0.30),
            )
        }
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
        "GPT" => Color::from_rgb(0.29, 0.87, 0.61),
        "CLD" => Color::from_rgb(1.00, 0.64, 0.36),
        "GEM" => Color::from_rgb(0.50, 0.81, 0.91),
        "YT" => Color::from_rgb(0.98, 0.45, 0.45),
        "NF" => Color::from_rgb(0.95, 0.34, 0.38),
        "SPT" => Color::from_rgb(0.29, 0.85, 0.50),
        "TT" => Color::from_rgb(0.50, 0.84, 0.92),
        "GH" => Color::from_rgb(0.77, 0.65, 1.00),
        _ => Color::from_rgb(0.66, 0.72, 0.80),
    }
}

/// Parse live connection log lines from `rcore` or `sing-box`.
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

    if let Some((lhs, rhs)) = trimmed.split_once("->") {
        let proto = ["tun/tcp", "tun/udp", "socks5", "http", "mixed", "dns"]
            .iter()
            .find(|p| trimmed.contains(&format!("[{p}]")))
            .copied()
            .unwrap_or("tcp");

        let lhs_trim = lhs.trim();
        let rhs_trim = rhs.trim();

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

#[cfg(target_os = "macos")]
fn read_process_rss_mb(pid: Option<u32>) -> Option<f64> {
    let target = pid.unwrap_or_else(std::process::id);
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &target.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let kb: f64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(kb / 1024.0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_process_rss_mb(_pid: Option<u32>) -> Option<f64> {
    None
}

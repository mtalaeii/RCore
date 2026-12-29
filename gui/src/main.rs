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

use iced::widget::{
    button, canvas, column, container, horizontal_rule, horizontal_space, pick_list, row,
    scrollable, text, text_input, toggler, vertical_space,
};
use iced::{time, window, Alignment, Color, Element, Length, Size, Subscription, Task, Theme};

use core::{
    check_core_version, probe_profile_latency, resolve_core_binary, CoreRuntime, LogEntry,
    LogLevelTag,
};
use downloader::{download_core, fetch_subscription_http};
use graph::{format_speed, format_total_bytes, SpeedGraph, TrafficTracker};
use profile::{
    generate_runtime_config, parse_bulk_profiles, AppTheme, CoreEngine, PersistedState, Profile,
    RoutingMode, SubscriptionItem, SystemProxyMode,
};

pub fn main() -> iced::Result {
    iced::application(App::title, App::update, App::view)
        .subscription(App::subscription)
        .theme(App::theme)
        .window(window::Settings {
            size: Size::new(1220.0, 780.0),
            min_size: Some(Size::new(920.0, 600.0)),
            exit_on_close_request: false,
            ..Default::default()
        })
        .run_with(App::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Subscriptions,
    Routing,
    Cores,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Info,
    Warn,
    Error,
    Debug,
}

struct App {
    state: PersistedState,
    runtime: Arc<CoreRuntime>,
    traffic: TrafficTracker,
    last_traffic_tick: Instant,
    active_tab: Tab,
    selected_group: String,
    search_query: String,
    import_input: String,
    sub_name_input: String,
    sub_url_input: String,
    sub_header_input: String,
    socks_port_input: String,
    http_port_input: String,
    log_filter: LogFilter,
    log_snapshot: Vec<LogEntry>,
    core_versions: [(CoreEngine, String); 3],
    downloading_cores: BTreeSet<u8>,
    updating_subs: BTreeSet<usize>,
    status_banner: String,
    testing_ids: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    CloseRequested,
    SwitchTab(Tab),
    SelectGroup(String),
    SearchChanged(String),
    ImportInputChanged(String),
    ImportProfiles,
    BrowseImportFile,
    ImportFileLoaded(Option<(String, String)>),
    SubNameChanged(String),
    SubUrlChanged(String),
    SubHeaderChanged(String),
    AddSubscription,
    UpdateSubscription(usize),
    SubscriptionFetched(usize, Result<String, String>),
    DeleteSubscription(usize),
    ConnectProfile(u64),
    DeleteProfile(u64),
    TestProfile(u64),
    TestAllVisible,
    ProbeFinished(u64, Option<u32>, String),
    ToggleConnect,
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
    CustomDirectChanged(String),
    CustomProxyChanged(String),
    CustomBlockChanged(String),
    ThemeSelected(AppTheme),
    LogFilterChanged(LogFilter),
    ClearLogs,
}

const LOG_LEVELS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "off"];

fn engine_key(e: CoreEngine) -> u8 {
    match e {
        CoreEngine::Rcore => 0,
        CoreEngine::SingBox => 1,
        CoreEngine::Xray => 2,
    }
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let state = PersistedState::load();
        let runtime = Arc::new(CoreRuntime::new());
        runtime.push_log(
            LogLevelTag::Info,
            format!(
                "[gui] rcore-gui ready — core: {}",
                state.settings.core.short_label()
            ),
        );

        let socks_port_input = state.settings.socks_port.to_string();
        let http_port_input = state.settings.http_port.to_string();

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
            last_traffic_tick: Instant::now(),
            active_tab: Tab::Dashboard,
            selected_group: "All".into(),
            search_query: String::new(),
            import_input: String::new(),
            sub_name_input: String::new(),
            sub_url_input: String::new(),
            sub_header_input: "xray".into(),
            socks_port_input,
            http_port_input,
            log_filter: LogFilter::All,
            log_snapshot: Vec::new(),
            core_versions,
            downloading_cores: BTreeSet::new(),
            updating_subs: BTreeSet::new(),
            status_banner: "Disconnected".into(),
            testing_ids: BTreeSet::new(),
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
        let status = if self.runtime.is_running() {
            "Connected"
        } else {
            "Disconnected"
        };
        format!(
            "rcore-gui — {} [{}]",
            self.state.settings.core.short_label(),
            status
        )
    }

    fn theme(&self) -> Theme {
        match self.state.settings.theme {
            AppTheme::TokyoNight => Theme::TokyoNight,
            AppTheme::Dark => Theme::Dark,
            AppTheme::Light => Theme::Light,
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            time::every(Duration::from_millis(250)).map(|_| Message::Tick),
            window::close_requests().map(|_| Message::CloseRequested),
        ])
    }

    fn save_state(&self) {
        if let Err(e) = self.state.save() {
            self.runtime
                .push_log(LogLevelTag::Warn, format!("[gui] failed saving state: {e}"));
        }
    }

    fn active_profile(&self) -> Option<&Profile> {
        let id = self.state.selected_profile_id?;
        self.state.profiles.iter().find(|p| p.id == id)
    }

    fn start_selected(&mut self) {
        let Some(profile) = self.active_profile().cloned() else {
            self.status_banner = "Select or import a profile first".into();
            self.runtime
                .push_log(LogLevelTag::Warn, "[gui] no profile selected");
            return;
        };

        let json_cfg = match generate_runtime_config(&profile, &self.state.settings) {
            Ok(j) => j,
            Err(e) => {
                let msg = format!("Config error: {e}");
                self.status_banner = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
                return;
            }
        };

        self.traffic.reset_session();
        match self.runtime.start(&profile, &self.state.settings, &json_cfg) {
            Ok(_) => {
                self.status_banner = format!("Connected: {}", profile.name);
                if self.state.settings.system_proxy {
                    self.apply_system_proxy(true);
                }
            }
            Err(e) => {
                let msg = format!("Start failed: {e}");
                self.status_banner = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
            }
        }
    }

    fn stop_active(&mut self) {
        self.runtime.stop();
        if self.state.settings.system_proxy {
            self.apply_system_proxy(false);
        }
        self.status_banner = "Disconnected".into();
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

    fn visible_profiles(&self) -> Vec<&Profile> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.state
            .profiles
            .iter()
            .filter(|p| {
                (self.selected_group == "All" || p.group == self.selected_group)
                    && (q.is_empty()
                        || p.name.to_ascii_lowercase().contains(&q)
                        || p.address.to_ascii_lowercase().contains(&q)
                        || p.protocol.to_ascii_lowercase().contains(&q))
            })
            .collect()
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
                    self.traffic.sample(
                        running,
                        self.state.settings.system_tun,
                        self.runtime.core_pid(),
                    );
                }
                if !running && self.status_banner.starts_with("Connected") {
                    self.status_banner = "Disconnected".into();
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
            Message::SwitchTab(tab) => {
                self.active_tab = tab;
                Task::none()
            }
            Message::SelectGroup(g) => {
                self.selected_group = g;
                Task::none()
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
                Task::none()
            }
            Message::ImportInputChanged(v) => {
                self.import_input = v;
                Task::none()
            }
            Message::ImportProfiles => {
                let raw = self.import_input.trim().to_string();
                if raw.is_empty() {
                    return Task::none();
                }
                let group = if self.selected_group == "All" {
                    "Local".to_string()
                } else {
                    self.selected_group.clone()
                };
                self.import_text_into_group(&raw, &group);
                self.import_input.clear();
                Task::none()
            }
            Message::BrowseImportFile => Task::perform(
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
            ),
            Message::ImportFileLoaded(opt) => {
                if let Some((fname, content)) = opt {
                    let group = if self.selected_group == "All" {
                        "Local".to_string()
                    } else {
                        self.selected_group.clone()
                    };
                    self.import_text_into_group(&content, &group);
                    self.runtime.push_log(
                        LogLevelTag::Info,
                        format!("[gui] imported from file '{fname}'"),
                    );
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
                let url = self.sub_url_input.trim().to_string();
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    self.status_banner = "Subscription URL must start with http:// or https://".into();
                    return Task::none();
                }
                let name = {
                    let n = self.sub_name_input.trim();
                    if n.is_empty() {
                        format!("Sub #{}", self.state.subscriptions.len() + 1)
                    } else {
                        n.to_string()
                    }
                };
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
                    name,
                    url: url.clone(),
                    header: header.clone(),
                });
                self.sub_name_input.clear();
                self.sub_url_input.clear();
                self.save_state();
                self.updating_subs.insert(idx);
                Task::perform(
                    async move { fetch_subscription_http(url, header).await.map_err(|e| format!("{e:#}")) },
                    move |res| Message::SubscriptionFetched(idx, res),
                )
            }
            Message::UpdateSubscription(idx) => {
                let Some(sub) = self.state.subscriptions.get(idx).cloned() else {
                    return Task::none();
                };
                self.updating_subs.insert(idx);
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
                                "Subscription '{}' returned no supported nodes (try header 'xray' or 'sing-box')",
                                sub.name
                            );
                            self.status_banner = msg.clone();
                            self.runtime.push_log(LogLevelTag::Warn, format!("[sub] {msg}"));
                        } else {
                            self.state.next_id = next_id;
                            // Replace old nodes in this subscription group cleanly
                            self.state.profiles.retain(|p| p.group != group);
                            let count = parsed.len();
                            let first_id = parsed[0].id;
                            self.state.profiles.extend(parsed);
                            if self.state.selected_profile_id.is_none() {
                                self.state.selected_profile_id = Some(first_id);
                            }
                            self.selected_group = group.clone();
                            self.status_banner =
                                format!("Updated '{group}': loaded {count} node(s)");
                            self.runtime
                                .push_log(LogLevelTag::Info, format!("[sub] {}", self.status_banner));
                            self.save_state();
                        }
                    }
                    Err(e) => {
                        self.status_banner = format!("Subscription '{}' failed: {e}", sub.name);
                        self.runtime.push_log(
                            LogLevelTag::Error,
                            format!("[sub] {}", self.status_banner),
                        );
                    }
                }
                Task::none()
            }
            Message::DeleteSubscription(idx) => {
                if idx < self.state.subscriptions.len() {
                    let removed = self.state.subscriptions.remove(idx);
                    self.state.profiles.retain(|p| p.group != removed.name);
                    self.save_state();
                }
                Task::none()
            }
            Message::ConnectProfile(id) => {
                self.state.selected_profile_id = Some(id);
                self.save_state();
                self.start_selected();
                Task::none()
            }
            Message::DeleteProfile(id) => {
                self.state.profiles.retain(|p| p.id != id);
                if self.state.selected_profile_id == Some(id) {
                    self.state.selected_profile_id = self.state.profiles.first().map(|p| p.id);
                }
                self.save_state();
                Task::none()
            }
            Message::TestProfile(id) => {
                let Some(prof) = self.state.profiles.iter().find(|p| p.id == id).cloned() else {
                    return Task::none();
                };
                self.testing_ids.insert(id);
                let rcore_path = self.state.settings.rcore_path.clone();
                Task::perform(probe_profile_latency(rcore_path, prof), |(pid, ms, log)| {
                    Message::ProbeFinished(pid, ms, log)
                })
            }
            Message::TestAllVisible => {
                let list: Vec<Profile> = self.visible_profiles().into_iter().cloned().collect();
                let mut tasks = Vec::with_capacity(list.len());
                let rcore_path = self.state.settings.rcore_path.clone();
                for prof in list {
                    self.testing_ids.insert(prof.id);
                    tasks.push(Task::perform(
                        probe_profile_latency(rcore_path.clone(), prof),
                        |(pid, ms, log)| Message::ProbeFinished(pid, ms, log),
                    ));
                }
                Task::batch(tasks)
            }
            Message::ProbeFinished(id, ms, log) => {
                self.testing_ids.remove(&id);
                if let Some(p) = self.state.profiles.iter_mut().find(|p| p.id == id) {
                    p.latency_ms = ms;
                }
                self.runtime.push_log(
                    if ms.is_some() {
                        LogLevelTag::Info
                    } else {
                        LogLevelTag::Warn
                    },
                    log,
                );
                self.save_state();
                Task::none()
            }
            Message::ToggleConnect => {
                if self.runtime.is_running() {
                    self.stop_active();
                } else {
                    self.start_selected();
                }
                Task::none()
            }
            Message::FinishFirstRunSetup => {
                self.state.settings.setup_completed = true;
                self.save_state();
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!(
                        "[gui] setup completed with core: {}",
                        self.state.settings.core.short_label()
                    ),
                );
                Task::none()
            }
            Message::CoreSelected(engine) => {
                self.state.settings.core = engine;
                self.save_state();
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!("[gui] selected core: {}", engine.short_label()),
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
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!("[core] selected custom {} binary: {path_str}", engine.binary_name()),
                );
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
                    format!("[core] downloading latest {} from GitHub...", engine.binary_name()),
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
                        self.status_banner = msg.clone();
                        self.runtime.push_log(LogLevelTag::Info, format!("[core] {msg}"));
                        return Task::perform(check_core_version(engine, path_str), |(e, v)| {
                            Message::CoreVersionResult(e, v)
                        });
                    }
                    Err(e) => {
                        let msg = format!("Download failed: {e}");
                        self.set_core_status(engine, msg.clone());
                        self.status_banner = msg.clone();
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
                self.state.settings.allow_lan = v;
                self.save_state();
                Task::none()
            }
            Message::LogLevelSelected(lvl) => {
                self.state.settings.log_level = lvl;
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

    fn import_text_into_group(&mut self, raw: &str, group: &str) {
        let mut next_id = self.state.next_id.max(1);
        let added = parse_bulk_profiles(raw, group, &mut next_id);
        if added.is_empty() {
            self.status_banner =
                "No valid vless/vmess/trojan/ss/wg/hy2 link or sing-box JSON found".into();
            self.runtime
                .push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_banner));
        } else {
            self.state.next_id = next_id;
            let count = added.len();
            let first_id = added[0].id;
            self.state.profiles.extend(added);
            if self.state.selected_profile_id.is_none() {
                self.state.selected_profile_id = Some(first_id);
            }
            self.status_banner = format!("Imported {count} profile(s) into '{group}'");
            self.runtime
                .push_log(LogLevelTag::Info, format!("[gui] {}", self.status_banner));
            self.save_state();
        }
    }

    fn view(&self) -> Element<'_, Message> {
        if !self.state.settings.setup_completed {
            return container(self.view_first_run_setup())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::app_surface)
                .into();
        }

        let top_bar = self.view_top_bar();
        let sidebar = self.view_sidebar();
        let main_pane: Element<'_, Message> = match self.active_tab {
            Tab::Dashboard => self.view_dashboard(),
            Tab::Subscriptions => self.view_subscriptions(),
            Tab::Routing => self.view_routing(),
            Tab::Cores => self.view_cores(),
            Tab::Logs => self.view_logs_full(),
        };

        let workspace = row![
            sidebar,
            container(main_pane)
                .width(Length::Fill)
                .height(Length::Fill),
        ]
        .spacing(10)
        .height(Length::Fill);

        container(column![top_bar, workspace].spacing(10).padding(10))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::app_surface)
            .into()
    }

    fn view_top_bar(&self) -> Element<'_, Message> {
        let running = self.runtime.is_running();
        let connect_btn = if running {
            button(text("■ Disconnect").size(13))
                .style(button::danger)
                .padding([7, 16])
                .on_press(Message::ToggleConnect)
        } else {
            button(text("▶ Connect").size(13))
                .style(button::success)
                .padding([7, 16])
                .on_press(Message::ToggleConnect)
        };

        let active_title = self
            .active_profile()
            .map(|p| format!("{} [{}]", p.name, p.protocol))
            .unwrap_or_else(|| "No server selected".into());

        let uptime_text = if running {
            let s = self.runtime.uptime_secs();
            format!(
                "● Online  {:02}:{:02}:{:02}",
                s / 3600,
                (s % 3600) / 60,
                s % 60
            )
        } else {
            format!("○ {}", self.status_banner)
        };

        let row1 = row![
            connect_btn,
            column![
                text(active_title).size(13),
                text(uptime_text).size(11).color(if running {
                    Color::from_rgb(0.20, 0.83, 0.60)
                } else {
                    Color::from_rgb(0.64, 0.70, 0.80)
                }),
            ]
            .spacing(1),
            horizontal_space(),
            text("Core:").size(12).color(Color::from_rgb(0.68, 0.74, 0.84)),
            pick_list(
                &CoreEngine::ALL[..],
                Some(self.state.settings.core),
                Message::CoreSelected,
            )
            .text_size(12),
            text("Route:").size(12).color(Color::from_rgb(0.68, 0.74, 0.84)),
            pick_list(
                &RoutingMode::ALL[..],
                Some(self.state.settings.routing_mode),
                Message::RoutingModeSelected,
            )
            .text_size(12),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let row2 = row![
            toggler(self.state.settings.system_tun)
                .label("System TUN")
                .on_toggle(Message::ToggleTun)
                .text_size(12),
            toggler(self.state.settings.system_proxy)
                .label("System Proxy")
                .on_toggle(Message::ToggleSystemProxy)
                .text_size(12),
            text("Side:").size(12).color(Color::from_rgb(0.68, 0.74, 0.84)),
            pick_list(
                &SystemProxyMode::ALL[..],
                Some(self.state.settings.system_proxy_mode),
                Message::SystemProxyModeSelected,
            )
            .text_size(12),
            horizontal_space(),
            text(format!("↓ {}", format_speed(self.traffic.current_down_bps)))
                .size(12)
                .color(Color::from_rgb(0.20, 0.83, 0.60)),
            text(format!("↑ {}", format_speed(self.traffic.current_up_bps)))
                .size(12)
                .color(Color::from_rgb(0.38, 0.65, 0.98)),
            text(format!(
                "SOCKS :{} | HTTP :{}",
                self.state.settings.socks_port, self.state.settings.http_port
            ))
            .size(11)
            .color(Color::from_rgb(0.64, 0.72, 0.84)),
        ]
        .spacing(14)
        .align_y(Alignment::Center);

        container(column![row1, horizontal_rule(1), row2].spacing(8))
            .padding([10, 14])
            .width(Length::Fill)
            .style(theme::panel)
            .into()
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let nav_item = |label: &'static str, tab: Tab| {
            let active = self.active_tab == tab;
            button(text(label).size(13))
                .width(Length::Fill)
                .padding([8, 12])
                .style(move |t, s| theme::nav_button(t, s, active))
                .on_press(Message::SwitchTab(tab))
        };

        let telemetry_card = container(
            column![
                text("SESSION TRAFFIC").size(10).color(Color::from_rgb(0.56, 0.63, 0.74)),
                row![
                    text("↓").size(13).color(Color::from_rgb(0.20, 0.83, 0.60)),
                    text(format_speed(self.traffic.current_down_bps))
                        .size(12)
                        .color(Color::from_rgb(0.20, 0.83, 0.60)),
                    horizontal_space(),
                    text(format_total_bytes(self.traffic.total_down))
                        .size(11)
                        .color(Color::from_rgb(0.68, 0.74, 0.84)),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
                row![
                    text("↑").size(13).color(Color::from_rgb(0.38, 0.65, 0.98)),
                    text(format_speed(self.traffic.current_up_bps))
                        .size(12)
                        .color(Color::from_rgb(0.38, 0.65, 0.98)),
                    horizontal_space(),
                    text(format_total_bytes(self.traffic.total_up))
                        .size(11)
                        .color(Color::from_rgb(0.68, 0.74, 0.84)),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
            ]
            .spacing(6),
        )
        .padding(10)
        .width(Length::Fill)
        .style(theme::terminal_box);

        let endpoints_card = container(
            column![
                text("LOCAL INBOUNDS").size(10).color(Color::from_rgb(0.56, 0.63, 0.74)),
                text(format!(
                    "SOCKS5  {}:{}",
                    self.state.settings.listen_host(),
                    self.state.settings.socks_port
                ))
                .size(11),
                text(format!(
                    "HTTP    {}:{}",
                    self.state.settings.listen_host(),
                    self.state.settings.http_port
                ))
                .size(11),
                row![
                    text("Theme:").size(11),
                    pick_list(
                        &AppTheme::ALL[..],
                        Some(self.state.settings.theme),
                        Message::ThemeSelected,
                    )
                    .text_size(11),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(5),
        )
        .padding(10)
        .width(Length::Fill)
        .style(theme::terminal_box);

        container(
            column![
                row![
                    text("rcore-gui").size(17),
                    horizontal_space(),
                    text("v0.3").size(11).color(Color::from_rgb(0.55, 0.64, 0.76)),
                ]
                .align_y(Alignment::Center),
                horizontal_rule(1),
                nav_item("● Dashboard & Nodes", Tab::Dashboard),
                nav_item("⇄ Subscriptions", Tab::Subscriptions),
                nav_item("⚙ Routing & Ports", Tab::Routing),
                nav_item("◈ Core Manager", Tab::Cores),
                nav_item("▤ Full Logs", Tab::Logs),
                vertical_space(),
                telemetry_card,
                endpoints_card,
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fixed(215.0))
        .height(Length::Fill)
        .style(theme::sidebar)
        .into()
    }

    /// Classic NekoRay + v2rayN + Throne split dashboard:
    /// Top: Group tabs + Import + Zebra Server Data Table
    /// Bottom split: Live Download/Upload Speed Graph (left) + Live Log Console (right)
    fn view_dashboard(&self) -> Element<'_, Message> {
        let mut groups: BTreeSet<String> = BTreeSet::new();
        groups.insert("Local".into());
        for p in &self.state.profiles {
            groups.insert(p.group.clone());
        }

        let mut group_bar = row![button(text("All").size(12))
            .style(if self.selected_group == "All" {
                button::primary
            } else {
                button::secondary
            })
            .padding([4, 10])
            .on_press(Message::SelectGroup("All".into()))]
        .spacing(5)
        .align_y(Alignment::Center);

        for g in groups {
            let active = self.selected_group == g;
            let g_clone = g.clone();
            group_bar = group_bar.push(
                button(text(g).size(12))
                    .style(if active {
                        button::primary
                    } else {
                        button::secondary
                    })
                    .padding([4, 10])
                    .on_press(Message::SelectGroup(g_clone)),
            );
        }

        group_bar = group_bar
            .push(horizontal_space())
            .push(
                text_input("Filter server...", &self.search_query)
                    .on_input(Message::SearchChanged)
                    .width(Length::Fixed(190.0))
                    .size(12),
            )
            .push(
                button(text("Import File...").size(12))
                    .style(button::secondary)
                    .padding([5, 10])
                    .on_press(Message::BrowseImportFile),
            )
            .push(
                button(text("Test All").size(12))
                    .style(button::secondary)
                    .padding([5, 10])
                    .on_press(Message::TestAllVisible),
            );

        let import_bar = row![
            text_input(
                "Paste vless://, vmess://, trojan://, ss://, wg://, hy2:// link(s) or sing-box JSON...",
                &self.import_input
            )
            .on_input(Message::ImportInputChanged)
            .on_submit(Message::ImportProfiles)
            .size(12),
            button(text("+ Add").size(12))
                .style(button::primary)
                .padding([6, 14])
                .on_press(Message::ImportProfiles),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        // Table Header
        let table_hdr = container(
            row![
                text("#").width(Length::Fixed(28.0)).size(11),
                text("PROTO").width(Length::Fixed(86.0)).size(11),
                text("REMARKS / NAME").width(Length::FillPortion(3)).size(11),
                text("ADDRESS").width(Length::FillPortion(3)).size(11),
                text("PORT").width(Length::Fixed(54.0)).size(11),
                text("DELAY").width(Length::Fixed(72.0)).size(11),
                text("ACTIONS").width(Length::Fixed(166.0)).size(11),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .width(Length::Fill)
        .style(theme::table_header);

        let visible = self.visible_profiles();
        let running = self.runtime.is_running();
        let mut rows = column![].spacing(3);
        if visible.is_empty() {
            rows = rows.push(
                container(
                    text("No servers in this group. Paste a share link above, click 'Import File...', or add a subscription in the Subscriptions tab.")
                        .size(13)
                        .color(Color::from_rgb(0.62, 0.68, 0.78)),
                )
                .padding(22)
                .width(Length::Fill),
            );
        } else {
            for (idx, p) in visible.iter().enumerate() {
                let selected = self.state.selected_profile_id == Some(p.id);
                let is_testing = self.testing_ids.contains(&p.id);
                let lat_str = if is_testing {
                    "...".to_string()
                } else if let Some(ms) = p.latency_ms {
                    format!("{ms} ms")
                } else {
                    "—".to_string()
                };
                let lat_color = match p.latency_ms {
                    Some(ms) if ms < 250 => Color::from_rgb(0.20, 0.83, 0.60),
                    Some(ms) if ms < 600 => Color::from_rgb(0.96, 0.76, 0.25),
                    Some(_) => Color::from_rgb(0.96, 0.42, 0.45),
                    None => Color::from_rgb(0.55, 0.60, 0.70),
                };
                let idx_label = if selected && running {
                    "●".to_string()
                } else {
                    format!("{}", idx + 1)
                };
                let proto_owned = p.protocol.clone();

                let row_el = container(
                    row![
                        text(idx_label)
                            .width(Length::Fixed(28.0))
                            .size(12)
                            .color(if selected && running {
                                Color::from_rgb(0.20, 0.83, 0.60)
                            } else {
                                Color::from_rgb(0.58, 0.64, 0.74)
                            }),
                        container(text(&p.protocol).size(11))
                            .padding([2, 7])
                            .width(Length::Fixed(86.0))
                            .style(move |_| theme::protocol_chip(&proto_owned)),
                        text(&p.name).width(Length::FillPortion(3)).size(12),
                        text(&p.address)
                            .width(Length::FillPortion(3))
                            .size(12)
                            .color(Color::from_rgb(0.68, 0.74, 0.84)),
                        text(p.port.to_string())
                            .width(Length::Fixed(54.0))
                            .size(12)
                            .color(Color::from_rgb(0.68, 0.74, 0.84)),
                        text(lat_str)
                            .width(Length::Fixed(72.0))
                            .size(12)
                            .color(lat_color),
                        row![
                            button(text(if selected && running { "Active" } else { "Use" }).size(11))
                                .style(if selected && running {
                                    button::success
                                } else {
                                    button::primary
                                })
                                .padding([3, 8])
                                .on_press(Message::ConnectProfile(p.id)),
                            button(text("Test").size(11))
                                .style(button::secondary)
                                .padding([3, 7])
                                .on_press(Message::TestProfile(p.id)),
                            button(text("×").size(11))
                                .style(button::danger)
                                .padding([3, 7])
                                .on_press(Message::DeleteProfile(p.id)),
                        ]
                        .spacing(4)
                        .width(Length::Fixed(166.0)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .width(Length::Fill)
                .style(move |t| theme::table_row(t, idx, selected, running));

                rows = rows.push(row_el);
            }
        }

        let server_panel = container(
            column![
                group_bar,
                import_bar,
                table_hdr,
                scrollable(rows).height(Length::Fill),
            ]
            .spacing(7),
        )
        .padding(10)
        .width(Length::Fill)
        .height(Length::FillPortion(6))
        .style(theme::panel);

        // Bottom Split: Live Speed Graph (left) + Live Log Console (right)
        let is_light = self.state.settings.theme == AppTheme::Light;
        let graph_panel = container(
            column![
                row![
                    text("REAL-TIME SPEED").size(11).color(Color::from_rgb(0.60, 0.68, 0.80)),
                    horizontal_space(),
                    text(format!(
                        "↓ {} ({})",
                        format_speed(self.traffic.current_down_bps),
                        format_total_bytes(self.traffic.total_down)
                    ))
                    .size(11)
                    .color(Color::from_rgb(0.20, 0.83, 0.60)),
                    text(format!(
                        "↑ {} ({})",
                        format_speed(self.traffic.current_up_bps),
                        format_total_bytes(self.traffic.total_up)
                    ))
                    .size(11)
                    .color(Color::from_rgb(0.38, 0.65, 0.98)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                container(
                    canvas(SpeedGraph {
                        down: &self.traffic.down_history,
                        up: &self.traffic.up_history,
                        peak_bps: self.traffic.peak_bps(),
                        is_light,
                    })
                    .width(Length::Fill)
                    .height(Length::Fill)
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::terminal_box),
            ]
            .spacing(6),
        )
        .padding(10)
        .width(Length::FillPortion(5))
        .height(Length::Fill)
        .style(theme::panel);

        let log_panel = container(self.view_log_console_inner(true))
            .padding(10)
            .width(Length::FillPortion(5))
            .height(Length::Fill)
            .style(theme::panel);

        let bottom_split = row![graph_panel, log_panel]
            .spacing(10)
            .height(Length::FillPortion(4));

        column![server_panel, bottom_split].spacing(10).into()
    }

    fn view_subscriptions(&self) -> Element<'_, Message> {
        let add_card = container(
            column![
                text("Add Subscription URL").size(15),
                text("Supports Base64 share-link lists, plain share links (VLESS/VMess/Trojan/SS/WG/Hy2), and sing-box JSON subscriptions.")
                    .size(12)
                    .color(Color::from_rgb(0.66, 0.72, 0.82)),
                row![
                    text_input("Group Name (e.g. Provider A)", &self.sub_name_input)
                        .on_input(Message::SubNameChanged)
                        .width(Length::Fixed(180.0))
                        .size(12),
                    text_input("https://sub.example.com/token", &self.sub_url_input)
                        .on_input(Message::SubUrlChanged)
                        .on_submit(Message::AddSubscription)
                        .size(12),
                    text_input("Header: xray / sing-box", &self.sub_header_input)
                        .on_input(Message::SubHeaderChanged)
                        .width(Length::Fixed(160.0))
                        .size(12),
                    button(text("+ Add & Fetch").size(12))
                        .style(button::success)
                        .padding([6, 14])
                        .on_press(Message::AddSubscription),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::panel);

        let mut list_col = column![].spacing(8);
        if self.state.subscriptions.is_empty() {
            list_col = list_col.push(
                container(
                    text("No subscriptions added yet.")
                        .size(13)
                        .color(Color::from_rgb(0.62, 0.68, 0.78)),
                )
                .padding(20),
            );
        } else {
            for (idx, sub) in self.state.subscriptions.iter().enumerate() {
                let updating = self.updating_subs.contains(&idx);
                let node_count = self
                    .state
                    .profiles
                    .iter()
                    .filter(|p| p.group == sub.name)
                    .count();
                let card = container(
                    row![
                        column![
                            text(format!("{}  ({node_count} nodes)", sub.name)).size(14),
                            text(format!("{}  •  Header: {}", sub.url, sub.header))
                                .size(11)
                                .color(Color::from_rgb(0.64, 0.70, 0.80)),
                        ]
                        .spacing(3),
                        horizontal_space(),
                        button(text(if updating { "Updating..." } else { "↻ Update Now" }).size(12))
                            .style(button::primary)
                            .padding([5, 12])
                            .on_press(Message::UpdateSubscription(idx)),
                        button(text("Delete").size(12))
                            .style(button::danger)
                            .padding([5, 10])
                            .on_press(Message::DeleteSubscription(idx)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding(12)
                .width(Length::Fill)
                .style(theme::panel);
                list_col = list_col.push(card);
            }
        }

        column![add_card, scrollable(list_col).height(Length::Fill)]
            .spacing(10)
            .into()
    }

    fn view_routing(&self) -> Element<'_, Message> {
        let inbound_card = container(
            column![
                text("Inbound & System Mode").size(15),
                horizontal_rule(1),
                row![
                    text("SOCKS5 Port:").width(Length::Fixed(110.0)).size(12),
                    text_input("1080", &self.socks_port_input)
                        .on_input(Message::SocksPortChanged)
                        .width(Length::Fixed(90.0))
                        .size(12),
                    text("HTTP Port:").width(Length::Fixed(90.0)).size(12),
                    text_input("8080", &self.http_port_input)
                        .on_input(Message::HttpPortChanged)
                        .width(Length::Fixed(90.0))
                        .size(12),
                    toggler(self.state.settings.allow_lan)
                        .label("Allow LAN (0.0.0.0)")
                        .on_toggle(Message::ToggleAllowLan)
                        .text_size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    toggler(self.state.settings.system_tun)
                        .label("System TUN (full OS tunnel)")
                        .on_toggle(Message::ToggleTun)
                        .text_size(12),
                    toggler(self.state.settings.system_proxy)
                        .label("System Proxy")
                        .on_toggle(Message::ToggleSystemProxy)
                        .text_size(12),
                    text("Proxy Side:").size(12),
                    pick_list(
                        &SystemProxyMode::ALL[..],
                        Some(self.state.settings.system_proxy_mode),
                        Message::SystemProxyModeSelected,
                    )
                    .text_size(12),
                ]
                .spacing(14)
                .align_y(Alignment::Center),
                row![
                    text("Log Level:").width(Length::Fixed(110.0)).size(12),
                    pick_list(
                        &LOG_LEVELS[..],
                        LOG_LEVELS
                            .iter()
                            .copied()
                            .find(|l| *l == self.state.settings.log_level),
                        |s: &str| Message::LogLevelSelected(s.to_string()),
                    )
                    .text_size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::panel);

        let routing_card = container(
            column![
                text("Routing & Rule-Sets").size(15),
                horizontal_rule(1),
                row![
                    text("Routing Preset:").width(Length::Fixed(130.0)).size(12),
                    pick_list(
                        &RoutingMode::ALL[..],
                        Some(self.state.settings.routing_mode),
                        Message::RoutingModeSelected,
                    )
                    .text_size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Direct Domains:").width(Length::Fixed(130.0)).size(12),
                    text_input(
                        "e.g. .ir, example.local (comma-separated)",
                        &self.state.settings.custom_direct_domains
                    )
                    .on_input(Message::CustomDirectChanged)
                    .size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Proxy Domains:").width(Length::Fixed(130.0)).size(12),
                    text_input(
                        "e.g. github.com, openai.com (comma-separated)",
                        &self.state.settings.custom_proxy_domains
                    )
                    .on_input(Message::CustomProxyChanged)
                    .size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Block Domains:").width(Length::Fixed(130.0)).size(12),
                    text_input(
                        "e.g. ads.example.com (comma-separated)",
                        &self.state.settings.custom_block_domains
                    )
                    .on_input(Message::CustomBlockChanged)
                    .size(12),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::panel);

        scrollable(column![inbound_card, routing_card].spacing(10)).into()
    }

    fn core_cards_list(&self) -> Element<'_, Message> {
        let choices = [
            (
                CoreEngine::Rcore,
                "★ Recommended — Default",
                "100% pure-Rust core — VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, dual-stack TUN, .srs GeoIP/GeoSite rules, built-in real-delay probes.",
                "Auto-detect rcore in cores/ folder or PATH",
            ),
            (
                CoreEngine::SingBox,
                "Compatible",
                "Upstream sing-box core — shares the exact same sing-box 1.11/1.12+ JSON configs, System TUN, and .srs rule-sets.",
                "Auto-detect sing-box in cores/ folder or PATH",
            ),
            (
                CoreEngine::Xray,
                "Compatible",
                "Xray-core — runs VLESS, VMess, Trojan, and Shadowsocks profiles with GeoIP/GeoSite routing over SOCKS5 & HTTP System Proxy.",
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

            let badge_color = if engine == CoreEngine::Rcore {
                Color::from_rgb(0.20, 0.83, 0.60)
            } else {
                Color::from_rgb(0.62, 0.70, 0.82)
            };

            let card = container(
                column![
                    row![
                        text(engine.short_label()).size(15),
                        text(format!(" [{badge}]")).size(11).color(badge_color),
                        horizontal_space(),
                        text(ver_str).size(11).color(if downloading {
                            Color::from_rgb(0.38, 0.65, 0.98)
                        } else if missing {
                            Color::from_rgb(0.96, 0.50, 0.45)
                        } else {
                            Color::from_rgb(0.20, 0.83, 0.60)
                        }),
                        button(text(if downloading { "Downloading..." } else { "⬇ Download" }).size(12))
                            .style(button::primary)
                            .padding([5, 11])
                            .on_press(Message::DownloadCore(engine)),
                        button(text(if selected { "Selected ✓" } else { "Use Core" }).size(12))
                            .style(if selected {
                                button::success
                            } else {
                                button::secondary
                            })
                            .padding([5, 12])
                            .on_press(Message::CoreSelected(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(desc).size(12).color(Color::from_rgb(0.70, 0.76, 0.85)),
                    row![
                        text("Binary path:").size(12),
                        text_input(placeholder, path_val)
                            .on_input(move |v| Message::CorePathChanged(engine, v))
                            .size(12),
                        button(text("Browse...").size(12))
                            .style(button::secondary)
                            .padding([5, 10])
                            .on_press(Message::BrowseCoreBinary(engine)),
                        button(text("Check").size(12))
                            .style(button::secondary)
                            .padding([5, 10])
                            .on_press(Message::CheckCoreVersion(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(8),
            )
            .padding(14)
            .width(Length::Fill)
            .style(if selected {
                theme::selected_card
            } else {
                theme::panel
            });

            cards = cards.push(card);
        }
        cards.into()
    }

    fn view_cores(&self) -> Element<'_, Message> {
        let header = container(
            column![
                text("Core Manager").size(16),
                text("Download the latest core directly from GitHub Releases, or click Browse... to pick any custom local binary.")
                    .size(12)
                    .color(Color::from_rgb(0.68, 0.74, 0.84)),
            ]
            .spacing(4),
        )
        .padding(12)
        .width(Length::Fill)
        .style(theme::panel);

        scrollable(column![header, self.core_cards_list()].spacing(10)).into()
    }

    fn view_first_run_setup(&self) -> Element<'_, Message> {
        let continue_label = format!("Continue with {} →", self.state.settings.core.short_label());
        container(
            column![
                text("Welcome to rcore-gui").size(24),
                text("Select your preferred proxy core below. Click ⬇ Download to install it automatically, or Browse... to select a local binary. We recommend rcore.")
                    .size(13)
                    .color(Color::from_rgb(0.70, 0.76, 0.85)),
                horizontal_rule(1),
                scrollable(self.core_cards_list()).height(Length::Fill),
                row![
                    text("Theme:").size(12),
                    pick_list(
                        &AppTheme::ALL[..],
                        Some(self.state.settings.theme),
                        Message::ThemeSelected,
                    )
                    .text_size(12),
                    horizontal_space(),
                    button(text(continue_label).size(14))
                        .style(button::success)
                        .padding([10, 22])
                        .on_press(Message::FinishFirstRunSetup),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(12)
            .max_width(920.0),
        )
        .padding(24)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .into()
    }

    fn view_log_console_inner(&self, compact: bool) -> Element<'_, Message> {
        let fbtn = |label: &'static str, f: LogFilter| {
            button(text(label).size(11))
                .style(if self.log_filter == f {
                    button::primary
                } else {
                    button::secondary
                })
                .padding([2, 8])
                .on_press(Message::LogFilterChanged(f))
        };

        let toolbar = row![
            text(if compact { "CORE LOGS" } else { "LIVE LOG CONSOLE" })
                .size(11)
                .color(Color::from_rgb(0.60, 0.68, 0.80)),
            fbtn("All", LogFilter::All),
            fbtn("Info", LogFilter::Info),
            fbtn("Warn", LogFilter::Warn),
            fbtn("Err", LogFilter::Error),
            fbtn("Dbg", LogFilter::Debug),
            horizontal_space(),
            button(text("Clear").size(11))
                .style(button::danger)
                .padding([2, 8])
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
                LogLevelTag::Info => Color::from_rgb(0.78, 0.85, 0.92),
            };
            lines = lines.push(text(&entry.text).size(11).color(color));
        }

        column![
            toolbar,
            container(scrollable(lines).height(Length::Fill).width(Length::Fill))
                .padding(8)
                .height(Length::Fill)
                .width(Length::Fill)
                .style(theme::terminal_box),
        ]
        .spacing(6)
        .into()
    }

    fn view_logs_full(&self) -> Element<'_, Message> {
        container(self.view_log_console_inner(false))
            .padding(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::panel)
            .into()
    }
}

fn detect_initial_status(engine: CoreEngine, custom: &str) -> String {
    match resolve_core_binary(engine, custom) {
        Some(p) => format!("Ready ({})", p.display()),
        None => "Not found — click ⬇ Download or Browse...".into(),
    }
}

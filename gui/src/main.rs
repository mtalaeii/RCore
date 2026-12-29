#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod core;
mod profile;
mod sysproxy;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use iced::widget::{
    button, column, container, horizontal_rule, horizontal_space, pick_list, row, scrollable, text,
    text_input, toggler,
};
use iced::{time, window, Alignment, Color, Element, Length, Size, Subscription, Task, Theme};

use core::{check_core_version, probe_profile_latency, resolve_core_binary, CoreRuntime, LogEntry, LogLevelTag};
use profile::{
    generate_runtime_config, parse_bulk_profiles, AppTheme, CoreEngine, PersistedState, Profile,
    RoutingMode, SubscriptionItem, SystemProxyMode,
};

pub fn main() -> iced::Result {
    iced::application(App::title, App::update, App::view)
        .subscription(App::subscription)
        .theme(App::theme)
        .window(window::Settings {
            size: Size::new(1120.0, 740.0),
            min_size: Some(Size::new(860.0, 560.0)),
            exit_on_close_request: false,
            ..Default::default()
        })
        .run_with(App::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Profiles,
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
    SubNameChanged(String),
    SubUrlChanged(String),
    SubHeaderChanged(String),
    AddSubscription,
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

impl App {
    fn new() -> (Self, Task<Message>) {
        let state = PersistedState::load();
        let runtime = Arc::new(CoreRuntime::new());
        runtime.push_log(
            LogLevelTag::Info,
            format!(
                "[gui] rcore-gui ready — selected core: {}",
                state.settings.core.short_label()
            ),
        );

        let socks_port_input = state.settings.socks_port.to_string();
        let http_port_input = state.settings.http_port.to_string();

        let core_versions = [
            (CoreEngine::Rcore, detect_initial_status(CoreEngine::Rcore, &state.settings.rcore_path)),
            (CoreEngine::SingBox, detect_initial_status(CoreEngine::SingBox, &state.settings.singbox_path)),
            (CoreEngine::Xray, detect_initial_status(CoreEngine::Xray, &state.settings.xray_path)),
        ];

        let rcore_p = state.settings.rcore_path.clone();
        let sb_p = state.settings.singbox_path.clone();
        let xray_p = state.settings.xray_path.clone();

        let app = Self {
            state,
            runtime,
            active_tab: Tab::Profiles,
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
            "rcore-gui • {} • {}",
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
                self.runtime.push_log(LogLevelTag::Error, format!("[gui] {msg}"));
                return;
            }
        };

        match self.runtime.start(&profile, &self.state.settings, &json_cfg) {
            Ok(_) => {
                self.status_banner = format!("Connected to {}", profile.name);
                if self.state.settings.system_proxy {
                    self.apply_system_proxy(true);
                }
            }
            Err(e) => {
                let msg = format!("Start failed: {e}");
                self.status_banner = msg.clone();
                self.runtime.push_log(LogLevelTag::Error, format!("[gui] {msg}"));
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
            Ok(msg) => self.runtime.push_log(LogLevelTag::Info, format!("[sysproxy] {msg}")),
            Err(e) => self.runtime.push_log(LogLevelTag::Error, format!("[sysproxy] {e}")),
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
                if !self.runtime.is_running() && self.status_banner.starts_with("Connected") {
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
                let mut next_id = self.state.next_id.max(1);
                let added = parse_bulk_profiles(&raw, &group, &mut next_id);
                self.state.next_id = next_id;
                if added.is_empty() {
                    self.status_banner = "No valid vless/vmess/trojan/ss/wg/hy2 link or JSON found".into();
                    self.runtime.push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_banner));
                } else {
                    let count = added.len();
                    let first_id = added[0].id;
                    self.state.profiles.extend(added);
                    if self.state.selected_profile_id.is_none() {
                        self.state.selected_profile_id = Some(first_id);
                    }
                    self.import_input.clear();
                    self.status_banner = format!("Imported {count} profile(s) into '{group}'");
                    self.runtime.push_log(LogLevelTag::Info, format!("[gui] {}", self.status_banner));
                    self.save_state();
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
                    if h.is_empty() { "xray".to_string() } else { h.to_string() }
                };
                self.state.subscriptions.push(SubscriptionItem {
                    name: name.clone(),
                    url,
                    header,
                });
                self.sub_name_input.clear();
                self.sub_url_input.clear();
                self.status_banner = format!("Saved subscription '{name}' (use `rcore sub` or paste links to import)");
                self.save_state();
                Task::none()
            }
            Message::DeleteSubscription(idx) => {
                if idx < self.state.subscriptions.len() {
                    self.state.subscriptions.remove(idx);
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
                    if ms.is_some() { LogLevelTag::Info } else { LogLevelTag::Warn },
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
                        "[gui] initial setup completed with core: {}",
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
            Message::CheckCoreVersion(engine) => {
                let p = self.state.settings.custom_path_for(engine).to_string();
                Task::perform(check_core_version(engine, p), |(e, v)| {
                    Message::CoreVersionResult(e, v)
                })
            }
            Message::CoreVersionResult(engine, ver) => {
                for (e, slot) in &mut self.core_versions {
                    if *e == engine {
                        *slot = ver.clone();
                    }
                }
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

    fn view(&self) -> Element<'_, Message> {
        if !self.state.settings.setup_completed {
            return self.view_first_run_setup();
        }
        let running = self.runtime.is_running();

        // 1. Top Control Bar (Throne + NekoRay style)
        let connect_btn = if running {
            button(text("Disconnect").size(14))
                .style(button::danger)
                .padding([8, 18])
                .on_press(Message::ToggleConnect)
        } else {
            button(text("Connect").size(14))
                .style(button::success)
                .padding([8, 18])
                .on_press(Message::ToggleConnect)
        };

        let active_name = self
            .active_profile()
            .map(|p| format!("{} [{}]", p.name, p.protocol))
            .unwrap_or_else(|| "No profile selected".into());

        let uptime_str = if running {
            let s = self.runtime.uptime_secs();
            format!("Connected {:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
        } else {
            self.status_banner.clone()
        };

        let top_row_1 = row![
            connect_btn,
            column![
                text(active_name).size(14),
                text(uptime_str).size(11).color(if running {
                    Color::from_rgb(0.45, 0.90, 0.55)
                } else {
                    Color::from_rgb(0.68, 0.72, 0.80)
                }),
            ]
            .spacing(2),
            horizontal_space(),
            text("Core:").size(13),
            pick_list(
                &CoreEngine::ALL[..],
                Some(self.state.settings.core),
                Message::CoreSelected,
            )
            .text_size(13),
            text("Route:").size(13),
            pick_list(
                &RoutingMode::ALL[..],
                Some(self.state.settings.routing_mode),
                Message::RoutingModeSelected,
            )
            .text_size(13),
        ]
        .spacing(12)
        .align_y(Alignment::Center);

        // Second strip: System TUN + System Proxy (with selectable HTTP / SOCKS5 / Both!)
        let top_row_2 = row![
            toggler(self.state.settings.system_tun)
                .label("System TUN")
                .on_toggle(Message::ToggleTun)
                .text_size(13),
            toggler(self.state.settings.system_proxy)
                .label("System Proxy")
                .on_toggle(Message::ToggleSystemProxy)
                .text_size(13),
            text("Proxy Side:").size(12),
            pick_list(
                &SystemProxyMode::ALL[..],
                Some(self.state.settings.system_proxy_mode),
                Message::SystemProxyModeSelected,
            )
            .text_size(12),
            horizontal_space(),
            text(format!(
                "SOCKS5 :{}  |  HTTP :{}",
                self.state.settings.socks_port, self.state.settings.http_port
            ))
            .size(12)
            .color(Color::from_rgb(0.62, 0.74, 0.92)),
        ]
        .spacing(14)
        .align_y(Alignment::Center);

        let header = container(column![top_row_1, top_row_2].spacing(8))
            .padding(12)
            .width(Length::Fill)
            .style(container::bordered_box);

        // 2. Navigation Bar (v2rayN + Throne tabs)
        let nav_btn = |label: &'static str, tab: Tab| {
            let active = self.active_tab == tab;
            button(text(label).size(13))
                .style(if active { button::primary } else { button::secondary })
                .padding([6, 14])
                .on_press(Message::SwitchTab(tab))
        };

        let nav_bar = row![
            nav_btn("Profiles", Tab::Profiles),
            nav_btn("Routing & Inbound", Tab::Routing),
            nav_btn("Core Manager", Tab::Cores),
            nav_btn("Logs", Tab::Logs),
            horizontal_space(),
            text("Theme:").size(12),
            pick_list(
                &AppTheme::ALL[..],
                Some(self.state.settings.theme),
                Message::ThemeSelected,
            )
            .text_size(12),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        // 3. Main Active Tab Content
        let body: Element<'_, Message> = match self.active_tab {
            Tab::Profiles => self.view_profiles(),
            Tab::Routing => self.view_routing(),
            Tab::Cores => self.view_cores(),
            Tab::Logs => self.view_logs(),
        };

        // 4. Compact Bottom Live Log / Status Strip (NekoRay style)
        let last_log = self
            .log_snapshot
            .last()
            .map(|e| e.text.as_str())
            .unwrap_or("Ready.");
        let footer = container(
            row![
                text(format!("Core: {}", self.state.settings.core.short_label())).size(11),
                text("•").size(11),
                text(format!(
                    "TUN: {}",
                    if self.state.settings.system_tun { "ON" } else { "OFF" }
                ))
                .size(11),
                text("•").size(11),
                text(format!(
                    "SysProxy: {}",
                    if self.state.settings.system_proxy {
                        self.state.settings.system_proxy_mode.to_string()
                    } else {
                        "OFF".into()
                    }
                ))
                .size(11),
                text("•").size(11),
                text(last_log).size(11).color(Color::from_rgb(0.70, 0.75, 0.82)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .width(Length::Fill)
        .style(container::bordered_box);

        column![header, nav_bar, container(body).height(Length::Fill).width(Length::Fill), footer]
            .spacing(8)
            .padding(10)
            .into()
    }

    fn view_first_run_setup(&self) -> Element<'_, Message> {
        let mut cards = column![].spacing(12);
        let choices = [
            (
                CoreEngine::Rcore,
                "★ Recommended — Default",
                "100% pure-Rust core with ultra-low RAM, VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, dual-stack TUN, .srs GeoIP/GeoSite rules, and built-in real-delay probes.",
                "Auto-detect rcore next to rcore-gui or on PATH",
            ),
            (
                CoreEngine::SingBox,
                "Compatible",
                "Upstream sing-box core — uses the exact same sing-box 1.11/1.12+ JSON configs, System TUN, and .srs rule-sets generated by rcore-gui.",
                "Auto-detect sing-box next to rcore-gui or on PATH",
            ),
            (
                CoreEngine::Xray,
                "Compatible",
                "Xray-core — runs VLESS, VMess, Trojan, and Shadowsocks profiles with GeoIP/GeoSite routing over SOCKS5 & HTTP System Proxy.",
                "Auto-detect xray next to rcore-gui or on PATH",
            ),
        ];

        for (engine, badge, desc, placeholder) in choices {
            let selected = self.state.settings.core == engine;
            let path_val = self.state.settings.custom_path_for(engine);
            let ver_str = self
                .core_versions
                .iter()
                .find(|(e, _)| *e == engine)
                .map(|(_, v)| v.as_str())
                .unwrap_or("Checking...");

            let badge_color = if engine == CoreEngine::Rcore {
                Color::from_rgb(0.45, 0.90, 0.55)
            } else {
                Color::from_rgb(0.65, 0.72, 0.84)
            };

            let card = container(
                column![
                    row![
                        text(engine.short_label()).size(16),
                        text(format!("  [{badge}]")).size(12).color(badge_color),
                        horizontal_space(),
                        text(ver_str)
                            .size(12)
                            .color(if ver_str.starts_with("Not found") {
                                Color::from_rgb(0.95, 0.55, 0.45)
                            } else {
                                Color::from_rgb(0.45, 0.90, 0.55)
                            }),
                        button(text(if selected { "Selected ✓" } else { "Select" }).size(12))
                            .style(if selected { button::success } else { button::secondary })
                            .padding([5, 14])
                            .on_press(Message::CoreSelected(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(desc).size(12).color(Color::from_rgb(0.74, 0.78, 0.86)),
                    row![
                        text("Binary path (optional):").size(12),
                        text_input(placeholder, path_val)
                            .on_input(move |v| Message::CorePathChanged(engine, v))
                            .size(12),
                        button(text("Check").size(11))
                            .style(button::secondary)
                            .padding([4, 10])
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
                container::bordered_box
            } else {
                container::rounded_box
            });

            cards = cards.push(card);
        }

        let continue_label = format!("Continue with {}", self.state.settings.core.short_label());
        let wizard = container(
            column![
                text("Welcome to rcore-gui").size(24),
                text("Choose which proxy core engine you want to use. We recommend rcore, and you can switch anytime in Core Manager.")
                    .size(13)
                    .color(Color::from_rgb(0.72, 0.76, 0.84)),
                horizontal_rule(1),
                scrollable(cards).height(Length::Fill),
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
            .max_width(860.0),
        )
        .padding(24)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill);

        wizard.into()
    }

    fn view_profiles(&self) -> Element<'_, Message> {
        // Group tabs
        let mut groups: BTreeSet<String> = BTreeSet::new();
        groups.insert("Local".into());
        for p in &self.state.profiles {
            groups.insert(p.group.clone());
        }
        let mut group_row = row![button(text("All").size(12))
            .style(if self.selected_group == "All" {
                button::primary
            } else {
                button::secondary
            })
            .padding([4, 10])
            .on_press(Message::SelectGroup("All".into()))]
        .spacing(6)
        .align_y(Alignment::Center);

        for g in groups {
            let active = self.selected_group == g;
            let g_clone = g.clone();
            group_row = group_row.push(
                button(text(g).size(12))
                    .style(if active { button::primary } else { button::secondary })
                    .padding([4, 10])
                    .on_press(Message::SelectGroup(g_clone)),
            );
        }
        group_row = group_row
            .push(horizontal_space())
            .push(
                text_input("Search name / host / protocol...", &self.search_query)
                    .on_input(Message::SearchChanged)
                    .width(Length::Fixed(220.0))
                    .size(12),
            )
            .push(
                button(text("Test All").size(12))
                    .style(button::secondary)
                    .padding([5, 10])
                    .on_press(Message::TestAllVisible),
            );

        // Quick import bar
        let import_bar = row![
            text_input(
                "Paste vless://, vmess://, trojan://, ss://, wg://, hy2:// link(s) or sing-box JSON...",
                &self.import_input
            )
            .on_input(Message::ImportInputChanged)
            .on_submit(Message::ImportProfiles)
            .size(12),
            button(text("+ Import").size(12))
                .style(button::primary)
                .padding([6, 14])
                .on_press(Message::ImportProfiles),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        // Table Header
        let table_header = container(
            row![
                text(" ").width(Length::Fixed(24.0)).size(12),
                text("Proto").width(Length::Fixed(85.0)).size(12),
                text("Name").width(Length::FillPortion(3)).size(12),
                text("Address").width(Length::FillPortion(3)).size(12),
                text("Latency").width(Length::Fixed(85.0)).size(12),
                text("Actions").width(Length::Fixed(180.0)).size(12),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .width(Length::Fill)
        .style(container::bordered_box);

        // Server Rows
        let visible = self.visible_profiles();
        let mut rows_col = column![].spacing(4);
        if visible.is_empty() {
            rows_col = rows_col.push(
                container(
                    text("No profiles yet. Paste a share link or sing-box JSON above and click + Import.")
                        .size(13)
                        .color(Color::from_rgb(0.65, 0.70, 0.78)),
                )
                .padding(24)
                .width(Length::Fill),
            );
        } else {
            for p in visible {
                let is_sel = self.state.selected_profile_id == Some(p.id);
                let is_testing = self.testing_ids.contains(&p.id);
                let marker = if is_sel && self.runtime.is_running() {
                    "●"
                } else if is_sel {
                    "▶"
                } else {
                    " "
                };
                let lat_text = if is_testing {
                    "...".to_string()
                } else if let Some(ms) = p.latency_ms {
                    format!("{ms} ms")
                } else {
                    "-".to_string()
                };
                let lat_color = match p.latency_ms {
                    Some(ms) if ms < 250 => Color::from_rgb(0.45, 0.90, 0.55),
                    Some(ms) if ms < 600 => Color::from_rgb(0.95, 0.80, 0.35),
                    Some(_) => Color::from_rgb(0.95, 0.45, 0.45),
                    None => Color::from_rgb(0.60, 0.64, 0.70),
                };

                let row_widget = container(
                    row![
                        text(marker)
                            .width(Length::Fixed(24.0))
                            .size(13)
                            .color(Color::from_rgb(0.45, 0.90, 0.55)),
                        text(&p.protocol)
                            .width(Length::Fixed(85.0))
                            .size(12)
                            .color(Color::from_rgb(0.55, 0.78, 0.98)),
                        text(&p.name).width(Length::FillPortion(3)).size(13),
                        text(format!("{}:{}", p.address, p.port))
                            .width(Length::FillPortion(3))
                            .size(12)
                            .color(Color::from_rgb(0.72, 0.76, 0.84)),
                        text(lat_text)
                            .width(Length::Fixed(85.0))
                            .size(12)
                            .color(lat_color),
                        row![
                            button(text(if is_sel { "Use" } else { "Select" }).size(11))
                                .style(if is_sel { button::primary } else { button::secondary })
                                .padding([3, 8])
                                .on_press(Message::ConnectProfile(p.id)),
                            button(text("Test").size(11))
                                .style(button::secondary)
                                .padding([3, 8])
                                .on_press(Message::TestProfile(p.id)),
                            button(text("Del").size(11))
                                .style(button::danger)
                                .padding([3, 8])
                                .on_press(Message::DeleteProfile(p.id)),
                        ]
                        .spacing(4)
                        .width(Length::Fixed(180.0)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(if is_sel {
                    container::bordered_box
                } else {
                    container::rounded_box
                });

                rows_col = rows_col.push(row_widget);
            }
        }

        // Compact Subscriptions Drawer at bottom of Profiles tab
        let mut sub_list = column![
            row![
                text("Subscriptions:").size(12),
                text_input("Name", &self.sub_name_input)
                    .on_input(Message::SubNameChanged)
                    .width(Length::Fixed(120.0))
                    .size(12),
                text_input("https://sub.example.com/token", &self.sub_url_input)
                    .on_input(Message::SubUrlChanged)
                    .size(12),
                text_input("Header (xray / sing-box)", &self.sub_header_input)
                    .on_input(Message::SubHeaderChanged)
                    .width(Length::Fixed(150.0))
                    .size(12),
                button(text("+ Save Sub").size(12))
                    .style(button::secondary)
                    .padding([5, 10])
                    .on_press(Message::AddSubscription),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
        ]
        .spacing(4);

        for (idx, s) in self.state.subscriptions.iter().enumerate() {
            sub_list = sub_list.push(
                row![
                    text(format!("• {} [{}] — {}", s.name, s.header, s.url)).size(11),
                    horizontal_space(),
                    button(text("Remove").size(11))
                        .style(button::danger)
                        .padding([2, 8])
                        .on_press(Message::DeleteSubscription(idx)),
                ]
                .align_y(Alignment::Center),
            );
        }

        column![
            group_row,
            import_bar,
            table_header,
            scrollable(rows_col).height(Length::Fill),
            container(sub_list)
                .padding(8)
                .width(Length::Fill)
                .style(container::bordered_box),
        ]
        .spacing(8)
        .into()
    }

    fn view_routing(&self) -> Element<'_, Message> {
        let inbound_card = container(
            column![
                text("Inbound & System Mode").size(16),
                horizontal_rule(1),
                row![
                    text("SOCKS5 Port:").width(Length::Fixed(130.0)).size(13),
                    text_input("1080", &self.socks_port_input)
                        .on_input(Message::SocksPortChanged)
                        .width(Length::Fixed(100.0))
                        .size(13),
                    text("HTTP Port:").width(Length::Fixed(100.0)).size(13),
                    text_input("8080", &self.http_port_input)
                        .on_input(Message::HttpPortChanged)
                        .width(Length::Fixed(100.0))
                        .size(13),
                    toggler(self.state.settings.allow_lan)
                        .label("Allow LAN (0.0.0.0)")
                        .on_toggle(Message::ToggleAllowLan)
                        .text_size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    toggler(self.state.settings.system_tun)
                        .label("System TUN (full OS tunnel)")
                        .on_toggle(Message::ToggleTun)
                        .text_size(13),
                    toggler(self.state.settings.system_proxy)
                        .label("System Proxy")
                        .on_toggle(Message::ToggleSystemProxy)
                        .text_size(13),
                    text("System Proxy Side:").size(13),
                    pick_list(
                        &SystemProxyMode::ALL[..],
                        Some(self.state.settings.system_proxy_mode),
                        Message::SystemProxyModeSelected,
                    )
                    .text_size(13),
                ]
                .spacing(14)
                .align_y(Alignment::Center),
                row![
                    text("Log Level:").width(Length::Fixed(130.0)).size(13),
                    pick_list(
                        &LOG_LEVELS[..],
                        LOG_LEVELS
                            .iter()
                            .copied()
                            .find(|l| *l == self.state.settings.log_level),
                        |s: &str| Message::LogLevelSelected(s.to_string()),
                    )
                    .text_size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(container::bordered_box);

        let routing_card = container(
            column![
                text("Routing & Rule-Sets").size(16),
                horizontal_rule(1),
                row![
                    text("Routing Preset:").width(Length::Fixed(150.0)).size(13),
                    pick_list(
                        &RoutingMode::ALL[..],
                        Some(self.state.settings.routing_mode),
                        Message::RoutingModeSelected,
                    )
                    .text_size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Direct Domains:").width(Length::Fixed(150.0)).size(13),
                    text_input(
                        "e.g. .ir, example.local (comma-separated)",
                        &self.state.settings.custom_direct_domains
                    )
                    .on_input(Message::CustomDirectChanged)
                    .size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Proxy Domains:").width(Length::Fixed(150.0)).size(13),
                    text_input(
                        "e.g. github.com, openai.com (comma-separated)",
                        &self.state.settings.custom_proxy_domains
                    )
                    .on_input(Message::CustomProxyChanged)
                    .size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    text("Block Domains:").width(Length::Fixed(150.0)).size(13),
                    text_input(
                        "e.g. ads.example.com (comma-separated)",
                        &self.state.settings.custom_block_domains
                    )
                    .on_input(Message::CustomBlockChanged)
                    .size(13),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(container::bordered_box);

        scrollable(column![inbound_card, routing_card].spacing(12)).into()
    }

    fn view_cores(&self) -> Element<'_, Message> {
        let mut col = column![
            text("Select Proxy Core Engine").size(16),
            text("rcore-gui is decoupled from the core binary. Choose rcore (always recommended) or switch to sing-box / xray anytime.")
                .size(12)
                .color(Color::from_rgb(0.70, 0.75, 0.82)),
        ]
        .spacing(10);

        let descriptions = [
            (
                CoreEngine::Rcore,
                "100% pure-Rust core — VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, dual-stack TUN, .srs GeoIP/GeoSite rules, built-in real-delay probes.",
                "Auto-detect rcore next to rcore-gui or on PATH",
            ),
            (
                CoreEngine::SingBox,
                "Upstream sing-box core — shares the exact same sing-box 1.11/1.12+ JSON configuration generated by rcore-gui.",
                "Auto-detect sing-box next to rcore-gui or on PATH",
            ),
            (
                CoreEngine::Xray,
                "Xray-core — translates VLESS/VMess/Trojan/Shadowsocks profiles and GeoIP/GeoSite rules into Xray JSON.",
                "Auto-detect xray next to rcore-gui or on PATH",
            ),
        ];

        for (engine, desc, placeholder) in descriptions {
            let selected = self.state.settings.core == engine;
            let path_val = self.state.settings.custom_path_for(engine);
            let ver_str = self
                .core_versions
                .iter()
                .find(|(e, _)| *e == engine)
                .map(|(_, v)| v.as_str())
                .unwrap_or("Checking...");

            let card = container(
                column![
                    row![
                        text(engine.short_label()).size(15),
                        horizontal_space(),
                        text(ver_str)
                            .size(12)
                            .color(if ver_str.starts_with("Not found") {
                                Color::from_rgb(0.95, 0.50, 0.45)
                            } else {
                                Color::from_rgb(0.45, 0.90, 0.55)
                            }),
                        button(text("Verify").size(12))
                            .style(button::secondary)
                            .padding([4, 10])
                            .on_press(Message::CheckCoreVersion(engine)),
                        button(text(if selected { "Selected" } else { "Use This Core" }).size(12))
                            .style(if selected { button::success } else { button::primary })
                            .padding([4, 12])
                            .on_press(Message::CoreSelected(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(desc).size(12).color(Color::from_rgb(0.72, 0.76, 0.84)),
                    row![
                        text("Binary Path (blank = auto-detect):").size(12),
                        text_input(placeholder, path_val)
                            .on_input(move |v| Message::CorePathChanged(engine, v))
                            .size(12),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(8),
            )
            .padding(14)
            .width(Length::Fill)
            .style(if selected {
                container::bordered_box
            } else {
                container::rounded_box
            });

            col = col.push(card);
        }

        scrollable(col).into()
    }

    fn view_logs(&self) -> Element<'_, Message> {
        let fbtn = |label: &'static str, f: LogFilter| {
            button(text(label).size(12))
                .style(if self.log_filter == f {
                    button::primary
                } else {
                    button::secondary
                })
                .padding([4, 10])
                .on_press(Message::LogFilterChanged(f))
        };

        let toolbar = row![
            fbtn("All", LogFilter::All),
            fbtn("Info", LogFilter::Info),
            fbtn("Warn", LogFilter::Warn),
            fbtn("Error", LogFilter::Error),
            fbtn("Debug", LogFilter::Debug),
            horizontal_space(),
            text(format!("{} line(s)", self.log_snapshot.len())).size(12),
            button(text("Clear").size(12))
                .style(button::danger)
                .padding([4, 10])
                .on_press(Message::ClearLogs),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut lines_col = column![].spacing(3);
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
                LogLevelTag::Warn => Color::from_rgb(0.96, 0.80, 0.35),
                LogLevelTag::Debug => Color::from_rgb(0.55, 0.78, 0.96),
                LogLevelTag::Info => Color::from_rgb(0.84, 0.88, 0.94),
            };
            lines_col = lines_col.push(text(&entry.text).size(12).color(color));
        }

        column![
            toolbar,
            container(scrollable(lines_col).height(Length::Fill).width(Length::Fill))
                .padding(10)
                .height(Length::Fill)
                .width(Length::Fill)
                .style(container::bordered_box),
        ]
        .spacing(8)
        .into()
    }
}

fn detect_initial_status(engine: CoreEngine, custom: &str) -> String {
    match resolve_core_binary(engine, custom) {
        Some(p) => format!("Found ({})", p.display()),
        None => "Not found".into(),
    }
}

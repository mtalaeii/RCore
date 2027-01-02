//! Persistent GUI state, profile/subscription models, share-link parsing,
//! and multi-core config generators (`sing-box` JSON for `rcore` & `sing-box`,
//! plus Xray JSON for `xray-core`).

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CoreEngine {
    #[default]
    Rcore,
    SingBox,
    Xray,
}

impl CoreEngine {
    pub const ALL: [CoreEngine; 3] = [CoreEngine::Rcore, CoreEngine::SingBox, CoreEngine::Xray];

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Rcore => "rcore",
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Rcore => "rcore (Recommended)",
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
        }
    }
}

impl fmt::Display for CoreEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RoutingMode {
    #[default]
    Global,
    RuleBypassLan,
    RuleBypassIran,
    Direct,
}

impl RoutingMode {
    pub const ALL: [RoutingMode; 4] = [
        RoutingMode::Global,
        RoutingMode::RuleBypassLan,
        RoutingMode::RuleBypassIran,
        RoutingMode::Direct,
    ];
}

impl fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RuleBypassIran => f.write_str("Rule: Bypass Iran (GeoIP+GeoSite)"),
            Self::RuleBypassLan => f.write_str("Rule: Bypass LAN only"),
            Self::Global => f.write_str("Global Proxy"),
            Self::Direct => f.write_str("Direct (Bypass All)"),
        }
    }
}

/// Selectable OS System Proxy mode: HTTP + SOCKS5 (default, matching Throne/NekoRay), HTTP only, or SOCKS5 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SystemProxyMode {
    #[default]
    Both,
    Http,
    Socks5,
}

impl SystemProxyMode {
    pub const ALL: [SystemProxyMode; 3] = [
        SystemProxyMode::Both,
        SystemProxyMode::Http,
        SystemProxyMode::Socks5,
    ];
}

impl fmt::Display for SystemProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http => f.write_str("HTTP Proxy"),
            Self::Socks5 => f.write_str("SOCKS5 Proxy"),
            Self::Both => f.write_str("HTTP + SOCKS5"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppTheme {
    #[default]
    TokyoNight,
    Dark,
    Light,
}

impl AppTheme {
    pub const ALL: [AppTheme; 3] = [AppTheme::TokyoNight, AppTheme::Dark, AppTheme::Light];
}

impl fmt::Display for AppTheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TokyoNight => f.write_str("Usque Dark"),
            Self::Dark => f.write_str("Obsidian Dark"),
            Self::Light => f.write_str("Warm Light"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: u64,
    pub name: String,
    pub group: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// Raw share link (`vless://`, `vmess://`, `trojan://`, `ss://`, `wg://`, `hy2://`, `dnstt://`, `noizdns://`, `slipstream://`, `dnst://`, `slipnet://`)
    /// OR raw `sing-box` JSON object string.
    pub raw: String,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub test_result: Option<String>,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub exit_location: Option<String>,
    #[serde(default)]
    pub unlocks: Vec<String>,
    #[serde(default)]
    pub speed_mbps: Option<f32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    #[serde(default)]
    pub upload: Option<u64>,
    #[serde(default)]
    pub download: Option<u64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub expire: Option<u64>,
    #[serde(default)]
    pub profile_title: Option<String>,
    #[serde(default)]
    pub web_page_url: Option<String>,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub update_interval_hours: Option<u64>,
    #[serde(default)]
    pub updated_at: Option<u64>,
}

impl SubscriptionInfo {
    pub fn used_bytes(&self) -> u64 {
        self.upload
            .unwrap_or(0)
            .saturating_add(self.download.unwrap_or(0))
    }

    pub fn has_display_info(&self) -> bool {
        self.upload.is_some()
            || self.download.is_some()
            || self.total.is_some()
            || self.expire.is_some()
            || self.web_page_url.is_some()
            || self.support_url.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionItem {
    pub name: String,
    pub url: String,
    #[serde(default = "default_sub_header")]
    pub header: String,
    #[serde(default)]
    pub info: Option<SubscriptionInfo>,
}

fn default_sub_header() -> String {
    "xray".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiSettings {
    #[serde(default)]
    pub setup_completed: bool,
    #[serde(default)]
    pub core: CoreEngine,
    #[serde(default)]
    pub rcore_path: String,
    #[serde(default)]
    pub singbox_path: String,
    #[serde(default)]
    pub xray_path: String,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub system_tun: bool,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub system_proxy_mode: SystemProxyMode,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub custom_direct_domains: String,
    #[serde(default)]
    pub custom_proxy_domains: String,
    #[serde(default)]
    pub custom_block_domains: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_diag_url")]
    pub diag_url: String,
    #[serde(default = "default_ws_url")]
    pub ws_url: String,
    #[serde(default = "default_diag_count")]
    pub diag_count: u32,
    #[serde(default = "default_diag_timeout")]
    pub diag_timeout: u32,
    #[serde(default)]
    pub theme: AppTheme,
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    #[serde(default = "default_window_opacity")]
    pub window_opacity: f32,
    #[serde(default = "default_true")]
    pub window_blur: bool,
    #[serde(default)]
    pub geoshield_enabled: bool,
    #[serde(default)]
    pub geoshield_preset: String,
    #[serde(default = "default_true")]
    pub geoshield_sync_tz: bool,
    #[serde(default = "default_true")]
    pub geoshield_sync_locale: bool,
    #[serde(default = "default_true")]
    pub geoshield_spoof_location: bool,
    #[serde(default = "default_true")]
    pub geoshield_webrtc: bool,
    #[serde(default = "default_true")]
    pub geoshield_webrtc_strict: bool,
    #[serde(default = "default_true")]
    pub geoshield_doh: bool,
    #[serde(default = "default_true")]
    pub geoshield_block_ipv6: bool,
    #[serde(default = "default_true")]
    pub geoshield_kill_switch: bool,
    #[serde(default = "default_true")]
    pub geoshield_bridge_enabled: bool,
    #[serde(default = "default_geoshield_port")]
    pub geoshield_bridge_port: u16,
    #[serde(default = "default_geoshield_poll")]
    pub geoshield_poll_secs: u64,
}

fn default_true() -> bool {
    true
}
fn default_geoshield_port() -> u16 {
    47821
}
fn default_geoshield_poll() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoShieldPresetChoice {
    pub id: &'static str,
    pub label: &'static str,
}

impl fmt::Display for GeoShieldPresetChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label)
    }
}

pub const GEOSHIELD_PRESET_CHOICES: &[GeoShieldPresetChoice] = &[
    GeoShieldPresetChoice { id: "", label: "Auto — Sync to Exit VPN IP" },
    // Europe
    GeoShieldPresetChoice { id: "de-fra", label: "Germany — Frankfurt (de-fra)" },
    GeoShieldPresetChoice { id: "de-ber", label: "Germany — Berlin (de-ber)" },
    GeoShieldPresetChoice { id: "de-muc", label: "Germany — Munich (de-muc)" },
    GeoShieldPresetChoice { id: "nl-ams", label: "Netherlands — Amsterdam (nl-ams)" },
    GeoShieldPresetChoice { id: "ch-zrh", label: "Switzerland — Zurich (ch-zrh)" },
    GeoShieldPresetChoice { id: "ch-gva", label: "Switzerland — Geneva (ch-gva)" },
    GeoShieldPresetChoice { id: "gb-lon", label: "United Kingdom — London (gb-lon)" },
    GeoShieldPresetChoice { id: "gb-man", label: "United Kingdom — Manchester (gb-man)" },
    GeoShieldPresetChoice { id: "fr-par", label: "France — Paris (fr-par)" },
    GeoShieldPresetChoice { id: "se-sto", label: "Sweden — Stockholm (se-sto)" },
    GeoShieldPresetChoice { id: "fi-hel", label: "Finland — Helsinki (fi-hel)" },
    GeoShieldPresetChoice { id: "no-osl", label: "Norway — Oslo (no-osl)" },
    GeoShieldPresetChoice { id: "dk-cph", label: "Denmark — Copenhagen (dk-cph)" },
    GeoShieldPresetChoice { id: "at-vie", label: "Austria — Vienna (at-vie)" },
    GeoShieldPresetChoice { id: "be-bru", label: "Belgium — Brussels (be-bru)" },
    GeoShieldPresetChoice { id: "ie-dub", label: "Ireland — Dublin (ie-dub)" },
    GeoShieldPresetChoice { id: "is-rek", label: "Iceland — Reykjavik (is-rek)" },
    GeoShieldPresetChoice { id: "es-mad", label: "Spain — Madrid (es-mad)" },
    GeoShieldPresetChoice { id: "pt-lis", label: "Portugal — Lisbon (pt-lis)" },
    GeoShieldPresetChoice { id: "it-mil", label: "Italy — Milan (it-mil)" },
    GeoShieldPresetChoice { id: "cz-prg", label: "Czechia — Prague (cz-prg)" },
    GeoShieldPresetChoice { id: "pl-waw", label: "Poland — Warsaw (pl-waw)" },
    GeoShieldPresetChoice { id: "ro-buh", label: "Romania — Bucharest (ro-buh)" },
    GeoShieldPresetChoice { id: "gr-ath", label: "Greece — Athens (gr-ath)" },
    GeoShieldPresetChoice { id: "bg-sof", label: "Bulgaria — Sofia (bg-sof)" },
    GeoShieldPresetChoice { id: "ua-iev", label: "Ukraine — Kyiv (ua-iev)" },
    GeoShieldPresetChoice { id: "tr-ist", label: "Turkey — Istanbul (tr-ist)" },
    // North America
    GeoShieldPresetChoice { id: "us-nyc", label: "United States — New York (us-nyc)" },
    GeoShieldPresetChoice { id: "us-lax", label: "United States — Los Angeles (us-lax)" },
    GeoShieldPresetChoice { id: "us-chi", label: "United States — Chicago (us-chi)" },
    GeoShieldPresetChoice { id: "us-mia", label: "United States — Miami (us-mia)" },
    GeoShieldPresetChoice { id: "us-den", label: "United States — Denver (us-den)" },
    GeoShieldPresetChoice { id: "us-dal", label: "United States — Dallas (us-dal)" },
    GeoShieldPresetChoice { id: "us-sea", label: "United States — Seattle (us-sea)" },
    GeoShieldPresetChoice { id: "us-sjc", label: "United States — San Jose (us-sjc)" },
    GeoShieldPresetChoice { id: "ca-tor", label: "Canada — Toronto (ca-tor)" },
    GeoShieldPresetChoice { id: "ca-mtl", label: "Canada — Montreal (ca-mtl)" },
    GeoShieldPresetChoice { id: "ca-van", label: "Canada — Vancouver (ca-van)" },
    GeoShieldPresetChoice { id: "mx-mex", label: "Mexico — Mexico City (mx-mex)" },
    // Middle East & Africa
    GeoShieldPresetChoice { id: "ae-dxb", label: "United Arab Emirates — Dubai (ae-dxb)" },
    GeoShieldPresetChoice { id: "il-tlv", label: "Israel — Tel Aviv (il-tlv)" },
    GeoShieldPresetChoice { id: "qa-doh", label: "Qatar — Doha (qa-doh)" },
    GeoShieldPresetChoice { id: "za-jnb", label: "South Africa — Johannesburg (za-jnb)" },
    // Asia-Pacific
    GeoShieldPresetChoice { id: "sg-sin", label: "Singapore — Singapore (sg-sin)" },
    GeoShieldPresetChoice { id: "jp-tyo", label: "Japan — Tokyo (jp-tyo)" },
    GeoShieldPresetChoice { id: "kr-sel", label: "South Korea — Seoul (kr-sel)" },
    GeoShieldPresetChoice { id: "hk-hkg", label: "Hong Kong — Hong Kong (hk-hkg)" },
    GeoShieldPresetChoice { id: "tw-tpe", label: "Taiwan — Taipei (tw-tpe)" },
    GeoShieldPresetChoice { id: "th-bkk", label: "Thailand — Bangkok (th-bkk)" },
    GeoShieldPresetChoice { id: "my-kul", label: "Malaysia — Kuala Lumpur (my-kul)" },
    GeoShieldPresetChoice { id: "id-jkt", label: "Indonesia — Jakarta (id-jkt)" },
    GeoShieldPresetChoice { id: "in-mum", label: "India — Mumbai (in-mum)" },
    GeoShieldPresetChoice { id: "au-syd", label: "Australia — Sydney (au-syd)" },
    GeoShieldPresetChoice { id: "au-mel", label: "Australia — Melbourne (au-mel)" },
    GeoShieldPresetChoice { id: "nz-akl", label: "New Zealand — Auckland (nz-akl)" },
    // South America
    GeoShieldPresetChoice { id: "br-sao", label: "Brazil — Sao Paulo (br-sao)" },
    GeoShieldPresetChoice { id: "ar-bue", label: "Argentina — Buenos Aires (ar-bue)" },
    GeoShieldPresetChoice { id: "cl-scl", label: "Chile — Santiago (cl-scl)" },
    GeoShieldPresetChoice { id: "co-bog", label: "Colombia — Bogota (co-bog)" },
];

pub fn find_geoshield_preset_choice(id: &str) -> GeoShieldPresetChoice {
    let trimmed = id.trim();
    GEOSHIELD_PRESET_CHOICES
        .iter()
        .copied()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed))
        .unwrap_or(GEOSHIELD_PRESET_CHOICES[0])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoShieldPollChoice {
    pub secs: u64,
    pub label: &'static str,
}

impl fmt::Display for GeoShieldPollChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label)
    }
}

pub const GEOSHIELD_POLL_CHOICES: &[GeoShieldPollChoice] = &[
    GeoShieldPollChoice { secs: 30, label: "30 sec (Fast)" },
    GeoShieldPollChoice { secs: 60, label: "60 sec (Default)" },
    GeoShieldPollChoice { secs: 120, label: "2 min" },
    GeoShieldPollChoice { secs: 300, label: "5 min" },
];

pub fn find_geoshield_poll_choice(secs: u64) -> GeoShieldPollChoice {
    GEOSHIELD_POLL_CHOICES
        .iter()
        .copied()
        .find(|p| p.secs == secs)
        .unwrap_or(GEOSHIELD_POLL_CHOICES[1])
}

fn default_socks_port() -> u16 {
    1080
}
fn default_http_port() -> u16 {
    8080
}
fn default_log_level() -> String {
    "info".into()
}
fn default_diag_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}
fn default_ws_url() -> String {
    "wss://echo.websocket.org/".into()
}
fn default_diag_count() -> u32 {
    3
}
fn default_diag_timeout() -> u32 {
    6
}
pub const DEFAULT_FONT_SIZE: f32 = 12.0;
pub const MIN_FONT_SIZE: f32 = 9.0;
pub const MAX_FONT_SIZE: f32 = 20.0;

fn default_font_size() -> f32 {
    DEFAULT_FONT_SIZE
}
fn default_window_opacity() -> f32 {
    0.84
}

/// Core capture log level: when the GUI setting is `"info"` (default), launch the core
/// at `"debug"` so clicking the `Debug` filter tab in Logs immediately displays debug output
/// without requiring a manual setting change & reconnect. Explicit `"warn"`/`"error"`/`"off"`
/// and `"debug"`/`"trace"` settings are honored verbatim.
pub fn effective_core_log_level(configured: &str) -> &str {
    match configured.trim() {
        "" | "info" => "debug",
        other => other,
    }
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            setup_completed: false,
            core: CoreEngine::Rcore,
            rcore_path: String::new(),
            singbox_path: String::new(),
            xray_path: String::new(),
            socks_port: default_socks_port(),
            http_port: default_http_port(),
            allow_lan: false,
            system_tun: false,
            system_proxy: false,
            system_proxy_mode: SystemProxyMode::Both,
            routing_mode: RoutingMode::Global,
            custom_direct_domains: String::new(),
            custom_proxy_domains: String::new(),
            custom_block_domains: String::new(),
            log_level: default_log_level(),
            diag_url: default_diag_url(),
            ws_url: default_ws_url(),
            diag_count: default_diag_count(),
            diag_timeout: default_diag_timeout(),
            theme: AppTheme::TokyoNight,
            font_size: default_font_size(),
            window_opacity: default_window_opacity(),
            window_blur: true,
            geoshield_enabled: false,
            geoshield_preset: String::new(),
            geoshield_sync_tz: true,
            geoshield_sync_locale: true,
            geoshield_spoof_location: true,
            geoshield_webrtc: true,
            geoshield_webrtc_strict: true,
            geoshield_doh: true,
            geoshield_block_ipv6: true,
            geoshield_kill_switch: true,
            geoshield_bridge_enabled: true,
            geoshield_bridge_port: default_geoshield_port(),
            geoshield_poll_secs: default_geoshield_poll(),
        }
    }
}

impl GuiSettings {
    pub fn listen_host(&self) -> &'static str {
        if self.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }
    }

    pub fn custom_path_for(&self, engine: CoreEngine) -> &str {
        match engine {
            CoreEngine::Rcore => &self.rcore_path,
            CoreEngine::SingBox => &self.singbox_path,
            CoreEngine::Xray => &self.xray_path,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default)]
    pub settings: GuiSettings,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionItem>,
    #[serde(default)]
    pub selected_profile_id: Option<u64>,
    #[serde(default = "default_next_id")]
    pub next_id: u64,
}

fn default_next_id() -> u64 {
    1
}

pub fn app_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("rcore-gui");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("rcore-gui");
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("rcore-gui");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config").join("rcore-gui");
        }
    }
    std::env::temp_dir().join("rcore-gui")
}

pub fn state_file_path() -> PathBuf {
    app_config_dir().join("state.json")
}

pub fn runtime_config_path(engine: CoreEngine) -> PathBuf {
    app_config_dir().join(format!("runtime-{}.json", engine.binary_name()))
}

impl PersistedState {
    pub fn load() -> Self {
        let path = state_file_path();
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut state: Self = serde_json::from_str(&text).unwrap_or_default();
        if state.settings.ws_url.trim() == "wss://echo.websocket.events" {
            state.settings.ws_url = default_ws_url();
        }
        if !state.settings.font_size.is_finite() {
            state.settings.font_size = default_font_size();
        } else {
            state.settings.font_size = state
                .settings
                .font_size
                .clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        }
        if !state.settings.window_opacity.is_finite() {
            state.settings.window_opacity = default_window_opacity();
        } else {
            state.settings.window_opacity = state.settings.window_opacity.clamp(0.45, 1.0);
        }
        state
    }

    pub fn save(&self) -> Result<()> {
        let dir = app_config_dir();
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string_pretty(self)?;
        fs::write(state_file_path(), json)?;
        Ok(())
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

pub fn is_slipnet_enc(s: &str) -> bool {
    strip_prefix_ascii_ci(s.trim(), "slipnet-enc://").is_some()
}

pub fn is_slipnet_bundle_enc(s: &str) -> bool {
    strip_prefix_ascii_ci(s.trim(), "slipnet-bundle-enc://").is_some()
}

/// Extract the first `slipnet-bundle-enc://...` token from clipboard/input text, if any.
pub fn find_slipnet_bundle_enc_uri(text: &str) -> Option<String> {
    let t = text.trim();
    if is_slipnet_bundle_enc(t) && !t.contains(char::is_whitespace) {
        return Some(t.to_string());
    }
    for tok in t.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';'));
        if is_slipnet_bundle_enc(clean) {
            return Some(clean.to_string());
        }
    }
    None
}

/// Check whether text contains a locked `slipnet-enc://` link.
pub fn contains_slipnet_enc_uri(text: &str) -> bool {
    let t = text.trim();
    if is_slipnet_enc(t) {
        return true;
    }
    t.split_whitespace().any(|tok| {
        let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';'));
        is_slipnet_enc(clean)
    })
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut dk = u;
    for _ in 1..iterations {
        let mut m = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key");
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for i in 0..32 {
            dk[i] ^= u[i];
        }
    }
    dk
}

/// Decrypt a password-encrypted SlipNet bundle (`slipnet-bundle-enc://<base64>`)
/// using SlipNet's exact `BundleCrypto` format (`[0x01][16B salt][12B IV][AES-256-GCM ct+tag]`,
/// PBKDF2-HMAC-SHA256 600,000 iterations).
pub fn decrypt_slipnet_bundle(link: &str, password: &str) -> Result<String> {
    if password.is_empty() {
        bail!("Password cannot be empty");
    }
    let b64 = strip_prefix_ascii_ci(link.trim(), "slipnet-bundle-enc://")
        .ok_or_else(|| anyhow!("expected slipnet-bundle-enc:// URI"))?
        .trim();
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let data = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .context("invalid Base64 inside slipnet-bundle-enc:// URI")?;

    if data.is_empty() || data[0] != 0x01 {
        bail!("Unsupported encrypted bundle format version");
    }
    if data.len() < 1 + 16 + 12 + 16 {
        bail!("Encrypted bundle is truncated");
    }
    let salt = &data[1..17];
    let iv = &data[17..29];
    let ct = &data[29..];

    let key = pbkdf2_hmac_sha256_32(password.as_bytes(), salt, 600_000);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("invalid AES-256 key"))?;
    let plain = cipher
        .decrypt(iv.into(), ct)
        .map_err(|_| anyhow!("Wrong password or corrupted bundle"))?;
    String::from_utf8(plain).context("Decrypted bundle is not valid UTF-8")
}

fn extract_tor_bridge_display_host(bridges: &[String]) -> String {
    for line in bridges {
        for tok in line.split_whitespace() {
            if let Some(url_str) = tok.strip_prefix("url=").or_else(|| tok.strip_prefix("URL=")) {
                if let Ok(u) = Url::parse(url_str) {
                    if let Some(h) = u.host_str() {
                        return h.trim_matches(|c| c == '[' || c == ']').to_string();
                    }
                }
            }
        }
    }
    "tor".to_string()
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.as_bytes()
        .get(..prefix.len())
        .map(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
        .unwrap_or(false)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_slipnet_pipe_resolvers(raw: &str, dns_transport: &str) -> (Vec<String>, Option<String>) {
    let mut resolvers = Vec::new();
    let mut dot: Option<String> = None;

    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.starts_with("https://") || s.starts_with("tls://") || s.starts_with("tcp://") {
            if s.starts_with("tls://") && dot.is_none() {
                dot = Some(s.to_string());
            }
            resolvers.push(s.to_string());
            continue;
        }
        // Strip SlipNet's trailing `:0` / `:1` authoritative flag
        let host_port = if let Some(rest) = s.strip_suffix(":0").or_else(|| s.strip_suffix(":1")) {
            if (rest.starts_with('[') && rest.contains("]:")) || rest.matches(':').count() == 1 {
                rest
            } else {
                s
            }
        } else {
            s
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            if let Some((h, tail)) = rest.split_once(']') {
                let p = tail
                    .strip_prefix(':')
                    .and_then(|ps| ps.parse::<u16>().ok())
                    .unwrap_or(53);
                (h.to_string(), p)
            } else {
                (host_port.to_string(), 53)
            }
        } else if host_port.matches(':').count() == 1 {
            let (h, ps) = host_port.split_once(':').unwrap();
            (h.to_string(), ps.parse::<u16>().unwrap_or(53))
        } else {
            (host_port.to_string(), 53)
        };
        if host.is_empty() {
            continue;
        }
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        match dns_transport {
            "tcp" => resolvers.push(format!("tcp://{host_fmt}:{port}")),
            "dot" => {
                let dot_port = if port == 53 { 853 } else { port };
                if dot.is_none() {
                    dot = Some(format!("tls://{host_fmt}:{dot_port}"));
                }
                resolvers.push(format!("{host_fmt}:{port}"));
            }
            _ => resolvers.push(format!("{host_fmt}:{port}")),
        }
    }

    (resolvers, dot)
}

struct ParsedSlipnetPipe {
    protocol_label: &'static str,
    name: String,
    address: String,
    port: u16,
    outbound: Value,
}

/// Parse `anonvector/SlipNet` pipe-delimited Base64 profile payload (versions v1..v30+):
/// `version|tunnelType|name|domain|resolvers|authMode|keepAlive|cc|port|host|gso|dnsttPublicKey|socksUser|socksPass|...`
fn parse_slipnet_pipe(dt: &str, frag: Option<&str>) -> Result<Option<ParsedSlipnetPipe>> {
    let fields: Vec<&str> = dt.split('|').collect();
    if fields.len() < 11 || fields[0].trim().parse::<u32>().is_err() {
        return Ok(None);
    }
    let get_f = |idx: usize| fields.get(idx).map(|s| s.trim()).unwrap_or("");
    let tunnel_type = get_f(1).to_ascii_lowercase();
    let domain = get_f(3).trim_matches('.').to_string();
    let name = {
        let n = get_f(2);
        if !n.is_empty() {
            n.to_string()
        } else {
            frag.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| domain.clone())
        }
    };

    // v17+: hidden resolvers (field 37) replace field 4 when field 36 == "1"
    let resolvers_raw = if get_f(36) == "1" && !get_f(37).is_empty() {
        get_f(37)
    } else {
        get_f(4)
    };
    let dns_transport = {
        let tr = get_f(22).to_ascii_lowercase();
        if tr.is_empty() { "udp".to_string() } else { tr }
    };
    let (mut resolvers, dot) = parse_slipnet_pipe_resolvers(resolvers_raw, &dns_transport);
    if resolvers.is_empty() {
        resolvers = if dns_transport == "tcp" {
            vec!["tcp://8.8.8.8:53".into(), "tcp://1.1.1.1:53".into()]
        } else {
            vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()]
        };
    }
    let doh = if dns_transport == "doh" && !get_f(21).is_empty() {
        Some(get_f(21).to_string())
    } else {
        None
    };

    let pubkey = get_f(11).to_string();
    let username = (!get_f(12).is_empty()).then(|| get_f(12).to_string());
    let password = (!get_f(13).is_empty()).then(|| get_f(13).to_string());
    let noiz_stealth = get_f(38) == "1";
    let mtu = get_f(39).parse::<u64>().ok().filter(|&m| m >= 48);
    let vaydns_dnstt_compat = get_f(41) == "1";
    let vaydns_cid_size = get_f(49).parse::<u64>().unwrap_or(0);

    match tunnel_type.as_str() {
        "ss" | "slipstream" | "slipstream_ssh" => {
            if domain.is_empty() {
                bail!("slipnet:// Slipstream profile missing domain");
            }
            let mut obj = Map::new();
            obj.insert("type".into(), json!("slipstream"));
            obj.insert("tag".into(), json!("proxy"));
            obj.insert("domain".into(), json!(domain));
            obj.insert("resolvers".into(), json!(resolvers));
            if let Some(d) = doh {
                obj.insert("doh".into(), json!(d));
            }
            if let Some(d) = dot {
                obj.insert("dot".into(), json!(d));
            }
            if let Some(u) = username {
                obj.insert("username".into(), json!(u));
            }
            if let Some(p) = password {
                obj.insert("password".into(), json!(p));
            }
            obj.insert("insecure".into(), json!(true));
            Ok(Some(ParsedSlipnetPipe {
                protocol_label: "Slipstream",
                name,
                address: domain,
                port: 53,
                outbound: Value::Object(obj),
            }))
        }
        "dnstt" | "dnstt_ssh" | "sayedns" | "sayedns_ssh" | "noizdns" | "noizdns_ssh"
        | "vaydns" | "vaydns_ssh" => {
            if domain.is_empty() {
                bail!("slipnet:// {tunnel_type} profile missing domain");
            }
            if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("slipnet:// {tunnel_type} profile missing valid 64-char hex public key");
            }
            let is_noiz = tunnel_type.starts_with("sayedns")
                || tunnel_type.starts_with("noizdns")
                || noiz_stealth;
            let is_vaydns = tunnel_type.starts_with("vaydns");
            let cid = if is_vaydns {
                if vaydns_dnstt_compat {
                    8
                } else if vaydns_cid_size > 0 {
                    vaydns_cid_size
                } else {
                    2
                }
            } else {
                8
            };
            let label = if is_vaydns {
                "VayDNS"
            } else if is_noiz {
                "NoizDNS"
            } else {
                "DNSTT"
            };
            let mut obj = Map::new();
            obj.insert("type".into(), json!("dnstt"));
            obj.insert("tag".into(), json!("proxy"));
            obj.insert("domain".into(), json!(domain));
            obj.insert("pubkey".into(), json!(pubkey));
            obj.insert("resolvers".into(), json!(resolvers));
            if let Some(d) = doh {
                obj.insert("doh".into(), json!(d));
            }
            if let Some(d) = dot {
                obj.insert("dot".into(), json!(d));
            }
            if cid != 8 {
                obj.insert("client_id_size".into(), json!(cid));
            }
            if is_noiz {
                obj.insert("noiz".into(), json!(true));
            }
            if let Some(m) = mtu {
                obj.insert("mtu".into(), json!(m));
            }
            if let Some(u) = username {
                obj.insert("username".into(), json!(u));
            }
            if let Some(p) = password {
                obj.insert("password".into(), json!(p));
            }
            Ok(Some(ParsedSlipnetPipe {
                protocol_label: label,
                name,
                address: domain,
                port: 53,
                outbound: Value::Object(obj),
            }))
        }
        "vless" => {
            let uuid = get_f(62);
            if uuid.is_empty() {
                bail!("slipnet:// VLESS profile missing UUID");
            }
            let security = {
                let s = get_f(63).to_ascii_lowercase();
                if s.is_empty() { "tls".to_string() } else { s }
            };
            let net = {
                let n = get_f(64).to_ascii_lowercase();
                if n.is_empty() { "ws".to_string() } else { n }
            };
            let path = {
                let p = get_f(65);
                if p.is_empty() { "/".to_string() } else { p.to_string() }
            };
            let server = {
                let cdn = get_f(66);
                if !cdn.is_empty() {
                    cdn.to_string()
                } else if !domain.is_empty() {
                    domain.clone()
                } else {
                    bail!("slipnet:// VLESS profile missing domain / CDN IP");
                }
            };
            let port = get_f(67).parse::<u16>().unwrap_or(443);
            let sni = {
                let s78 = get_f(78);
                let s71 = get_f(71);
                if !s78.is_empty() {
                    s78.to_string()
                } else if !s71.is_empty() {
                    s71.to_string()
                } else {
                    domain.clone()
                }
            };
            let mut obj = Map::new();
            obj.insert("type".into(), json!("vless"));
            obj.insert("tag".into(), json!("proxy"));
            obj.insert("server".into(), json!(server));
            obj.insert("server_port".into(), json!(port));
            obj.insert("uuid".into(), json!(uuid));
            if security == "tls" {
                let mut tmap = Map::new();
                tmap.insert("enabled".into(), json!(true));
                tmap.insert("insecure".into(), json!(true));
                if !sni.is_empty() {
                    tmap.insert("server_name".into(), json!(sni));
                }
                obj.insert("tls".into(), Value::Object(tmap));
            }
            if let Some(tr) = build_singbox_transport(&net, &domain, &path, "") {
                obj.insert("transport".into(), tr);
            }
            Ok(Some(ParsedSlipnetPipe {
                protocol_label: "VLESS",
                name,
                address: server,
                port,
                outbound: Value::Object(obj),
            }))
        }
        "snowflake" | "tor" => {
            let bridges_b64 = get_f(26);
            let bridges: Vec<String> = if !bridges_b64.is_empty() {
                let raw_lines = decode_b64_utf8(bridges_b64)
                    .context("decoding Base64 Tor bridge lines inside slipnet://")?;
                raw_lines
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from)
                    .collect()
            } else {
                Vec::new()
            };
            let display_name = if name.is_empty() {
                "Tor".to_string()
            } else {
                name
            };
            let display_host = extract_tor_bridge_display_host(&bridges);
            let mut obj = Map::new();
            obj.insert("type".into(), json!("tor"));
            obj.insert("tag".into(), json!("proxy"));
            if !bridges.is_empty() {
                obj.insert("bridges".into(), json!(bridges));
            }
            Ok(Some(ParsedSlipnetPipe {
                protocol_label: "Tor",
                name: display_name,
                address: display_host,
                port: 443,
                outbound: Value::Object(obj),
            }))
        }
        other => bail!("unsupported slipnet:// tunnel type '{other}'"),
    }
}

fn decode_b64_utf8(s: &str) -> Result<String> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .context("invalid Base64")?;
    String::from_utf8(bytes).context("Base64 is not UTF-8")
}

/// Parse one share link (`vless://`, `vmess://`, `trojan://`, `ss://`, `wg://`, `hy2://`,
/// `dnstt://`, `noizdns://`, `slipstream://`, `dnst://`, `slipnet://`)
/// OR a raw `sing-box` JSON object into a `Profile`.
pub fn parse_profile_input(raw: &str, group: &str, id: u64) -> Result<Profile> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty profile input");
    }

    // Raw sing-box JSON config
    if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed).context("invalid JSON config")?;
        let (proto, addr, port, tag) = extract_first_outbound_meta(&v)
            .unwrap_or_else(|| ("json".into(), "custom".into(), 0, "Custom JSON".into()));
        return Ok(Profile {
            id,
            name: tag,
            group: group.into(),
            protocol: proto,
            address: addr,
            port,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    if let Some(rest) = trimmed.strip_prefix("vmess://") {
        let json_str = decode_b64_utf8(rest).context("decoding vmess:// base64")?;
        let v: Value = serde_json::from_str(&json_str).context("parsing vmess:// JSON")?;
        let addr = v.get("add").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let port = v
            .get("port")
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(443) as u16;
        let name = v
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("{addr}:{port}"));
        if addr.is_empty() {
            bail!("vmess:// missing address");
        }
        return Ok(Profile {
            id,
            name,
            group: group.into(),
            protocol: "VMess".into(),
            address: addr,
            port,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    if let Some(rest) = trimmed.strip_prefix("ss://") {
        let (no_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, Some(percent_decode(b))),
            None => (rest, None),
        };
        let main_part = no_frag.split('?').next().unwrap_or(no_frag);
        let host_port = if let Some((_, hp)) = main_part.rsplit_once('@') {
            hp.trim_end_matches('/').to_string()
        } else {
            let dec = decode_b64_utf8(main_part.trim_end_matches('/'))?;
            dec.rsplit_once('@')
                .map(|(_, hp)| hp.to_string())
                .ok_or_else(|| anyhow!("legacy ss:// missing '@'"))?
        };
        let (addr, port) = split_host_port(&host_port)?;
        let name = frag
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{addr}:{port}"));
        return Ok(Profile {
            id,
            name,
            group: group.into(),
            protocol: "SS".into(),
            address: addr,
            port,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    if let Some(rest) = strip_prefix_ascii_ci(trimmed, "slipnet://") {
        let (b64_part, frag) = match rest.split_once('#') {
            Some((a, b)) => (a.trim(), Some(percent_decode(b))),
            None => (rest.trim(), None),
        };
        let dec = decode_b64_utf8(b64_part).context("decoding slipnet:// base64")?;
        let dt = dec.trim();
        if dt.starts_with("dnst://")
            || dt.starts_with("dnstt://")
            || dt.starts_with("noizdns://")
            || dt.starts_with("slipstream://")
            || dt.starts_with("vless://")
            || dt.starts_with("vmess://")
            || dt.starts_with("trojan://")
            || dt.starts_with("ss://")
        {
            let mut p = parse_profile_input(dt, group, id)?;
            if let Some(f) = frag.filter(|s| !s.is_empty()) {
                p.name = f;
            }
            p.raw = trimmed.to_string();
            return Ok(p);
        }
        if let Some(parsed) = parse_slipnet_pipe(dt, frag.as_deref())? {
            return Ok(Profile {
                id,
                name: parsed.name,
                group: group.into(),
                protocol: parsed.protocol_label.into(),
                address: parsed.address,
                port: parsed.port,
                raw: trimmed.to_string(),
                latency_ms: None,
                test_result: None,
                tx_bytes: 0,
                rx_bytes: 0,
                exit_ip: None,
                exit_location: None,
                unlocks: Vec::new(),
                speed_mbps: None,
            });
        }
        let v: Value = serde_json::from_str(dt).context("parsing slipnet:// JSON")?;
        let str_any = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return t.to_string();
                    }
                }
            }
            String::new()
        };
        let dom = str_any(&["domain", "tunnelDomain", "tunnel_domain", "server", "host"]);
        if dom.is_empty() {
            bail!("slipnet:// missing domain");
        }
        let ttype = str_any(&["tunnelType", "tunnel_type", "tunnel", "type", "protocol", "mode"])
            .to_ascii_lowercase();
        let proto = if ttype.contains("slipstream") || ttype.contains("quic") {
            "Slipstream"
        } else if ttype.contains("noiz") {
            "NoizDNS"
        } else if ttype.contains("vay") {
            "VayDNS"
        } else {
            "DNSTT"
        };
        let name = {
            let n = str_any(&["name", "remark", "tag", "title"]);
            if !n.is_empty() {
                n
            } else {
                frag.filter(|s| !s.is_empty()).unwrap_or_else(|| dom.clone())
            }
        };
        return Ok(Profile {
            id,
            name,
            group: group.into(),
            protocol: proto.into(),
            address: dom,
            port: 53,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    if let Some(rest) = strip_prefix_ascii_ci(trimmed, "dnc://") {
        let (no_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, Some(percent_decode(b))),
            None => (rest, None),
        };
        let (authority, query_opt) = match no_frag.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (no_frag, None),
        };
        let authority = authority.trim().trim_end_matches('/');
        let host_part = match authority.split_once('@') {
            Some((_, h)) => h,
            None => authority,
        };
        let mut first_dom = host_part
            .split(',')
            .map(|d| {
                let d = percent_decode(d);
                let d = d.trim().trim_end_matches('/');
                d.strip_suffix(":53").unwrap_or(d).trim_matches('.').to_string()
            })
            .find(|d| !d.is_empty())
            .unwrap_or_default();
        if first_dom.is_empty() {
            if let Some(q) = query_opt {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k.eq_ignore_ascii_case("domains") || k.eq_ignore_ascii_case("domain") {
                        if let Some(d) = v
                            .split(',')
                            .map(|x| x.trim().trim_matches('.'))
                            .find(|x| !x.is_empty())
                        {
                            first_dom = d.to_string();
                            break;
                        }
                    }
                }
            }
        }
        if first_dom.is_empty() {
            bail!("dnc:// URI missing delegated domain");
        }
        // Validate full link via outbound conversion so malformed keys fail early
        let _ = dnc_link_to_outbound(trimmed)?;
        let name = frag
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| first_dom.clone());
        return Ok(Profile {
            id,
            name,
            group: group.into(),
            protocol: "DNC".into(),
            address: first_dom,
            port: 53,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    if trimmed.starts_with("dnst://") {
        let u = Url::parse(trimmed).context("invalid dnst:// URI")?;
        let dom = u
            .host_str()
            .ok_or_else(|| anyhow!("dnst:// URI missing tunnel domain"))?
            .trim_matches(|c| c == '[' || c == ']' || c == '.')
            .to_string();
        let first_seg = u
            .path_segments()
            .and_then(|mut it| it.find(|s| !s.is_empty()))
            .unwrap_or("dnstt")
            .to_ascii_lowercase();
        let proto = match first_seg.as_str() {
            "slipstream" | "quic" => "Slipstream",
            "noizdns" => "NoizDNS",
            "vaydns" => "VayDNS",
            _ => "DNSTT",
        };
        let name = u
            .fragment()
            .map(percent_decode)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| dom.clone());
        return Ok(Profile {
            id,
            name,
            group: group.into(),
            protocol: proto.into(),
            address: dom,
            port: 53,
            raw: trimmed.to_string(),
            latency_ms: None,
            test_result: None,
            tx_bytes: 0,
            rx_bytes: 0,
            exit_ip: None,
            exit_location: None,
            unlocks: Vec::new(),
            speed_mbps: None,
        });
    }

    let (proto_label, norm_url, default_port) = if trimmed.starts_with("vless://") {
        ("VLESS", trimmed.to_string(), 443u16)
    } else if trimmed.starts_with("trojan://") {
        ("Trojan", trimmed.to_string(), 443u16)
    } else if let Some(rest) = trimmed.strip_prefix("wg://") {
        ("WireGuard", format!("wireguard://{rest}"), 51820u16)
    } else if trimmed.starts_with("wireguard://") {
        ("WireGuard", trimmed.to_string(), 51820u16)
    } else if let Some(rest) = trimmed.strip_prefix("hy2://") {
        ("Hysteria2", format!("hysteria2://{rest}"), 443u16)
    } else if trimmed.starts_with("hysteria2://") {
        ("Hysteria2", trimmed.to_string(), 443u16)
    } else if let Some(rest) = trimmed.strip_prefix("noizdns://") {
        ("NoizDNS", format!("dnstt://{rest}"), 53u16)
    } else if trimmed.starts_with("dnstt://") {
        let is_noiz = trimmed.contains("noiz=1") || trimmed.contains("noiz=true");
        (if is_noiz { "NoizDNS" } else { "DNSTT" }, trimmed.to_string(), 53u16)
    } else if trimmed.starts_with("slipstream://") {
        ("Slipstream", trimmed.to_string(), 53u16)
    } else {
        bail!("unsupported link format (supported: vless://, vmess://, trojan://, ss://, wg://, hy2://, dnstt://, noizdns://, slipstream://, dnc://, dnst://, slipnet://, or sing-box JSON)");
    };

    let u = Url::parse(&norm_url).with_context(|| format!("invalid {proto_label} URI"))?;
    let addr = u
        .host_str()
        .ok_or_else(|| anyhow!("{proto_label} URI missing host"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port().unwrap_or(default_port);
    let name = u
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{addr}:{port}"));

    Ok(Profile {
        id,
        name,
        group: group.into(),
        protocol: proto_label.into(),
        address: addr,
        port,
        raw: trimmed.to_string(),
        latency_ms: None,
        test_result: None,
        tx_bytes: 0,
        rx_bytes: 0,
        exit_ip: None,
        exit_location: None,
        unlocks: Vec::new(),
        speed_mbps: None,
    })
}

fn split_host_port(authority: &str) -> Result<(String, u16)> {
    let authority = authority.trim().trim_end_matches('/');
    if let Some(rest) = authority.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host"))?;
        let p: u16 = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("missing port"))?
            .parse()?;
        return Ok((h.to_string(), p));
    }
    let (h, p_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("missing host:port"))?;
    Ok((h.to_string(), p_str.parse()?))
}

fn extract_first_outbound_meta(v: &Value) -> Option<(String, String, u16, String)> {
    let list = v
        .get("outbounds")
        .and_then(|x| x.as_array())
        .or_else(|| v.get("endpoints").and_then(|x| x.as_array()))?;
    for ob in list {
        let ty = ob.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest") {
            continue;
        }
        let server = ob
            .get("server")
            .or_else(|| ob.get("domain"))
            .and_then(|x| x.as_str())
            .or_else(|| {
                ob.get("domains")
                    .and_then(|x| x.as_array())
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str())
            })
            .unwrap_or("custom")
            .to_string();
        let default_port = if matches!(ty, "dnstt" | "noizdns" | "vaydns" | "slipstream" | "dnc") {
            53
        } else if matches!(ty, "tor" | "snowflake") {
            443
        } else {
            0
        };
        let port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(default_port) as u16;
        let tag = ob
            .get("tag")
            .and_then(|x| x.as_str())
            .unwrap_or(ty)
            .to_string();
        return Some((ty.to_uppercase(), server, port, tag));
    }
    None
}

/// Parse multi-line text, base64-encoded subscription text, or single/multi-node `sing-box` JSON
/// into a list of profiles.
pub fn parse_bulk_profiles(text: &str, group: &str, next_id: &mut u64) -> Vec<Profile> {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        if let Ok(root) = serde_json::from_str::<Value>(trimmed) {
            let proxy_nodes = extract_all_proxy_outbounds(&root);
            if proxy_nodes.len() > 1 {
                let mut out = Vec::with_capacity(proxy_nodes.len());
                for (is_endpoint, ob) in proxy_nodes {
                    let ty = ob.get("type").and_then(|x| x.as_str()).unwrap_or("proxy");
                    let server = ob
                        .get("server")
                        .or_else(|| ob.get("domain"))
                        .and_then(|x| x.as_str())
                        .or_else(|| {
                            ob.get("domains")
                                .and_then(|x| x.as_array())
                                .and_then(|a| a.first())
                                .and_then(|x| x.as_str())
                        })
                        .or_else(|| {
                            ob.get("peers")
                                .and_then(|p| p.as_array())
                                .and_then(|a| a.first())
                                .and_then(|p| p.get("address"))
                                .and_then(|x| x.as_str())
                        })
                        .unwrap_or("custom")
                        .to_string();
                    let port = ob
                        .get("server_port")
                        .and_then(|x| x.as_u64())
                        .or_else(|| {
                            ob.get("peers")
                                .and_then(|p| p.as_array())
                                .and_then(|a| a.first())
                                .and_then(|p| p.get("port"))
                                .and_then(|x| x.as_u64())
                        })
                        .unwrap_or(0) as u16;
                    let tag = ob
                        .get("tag")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(ty)
                        .to_string();

                    let mut single_ob = ob.clone();
                    if let Some(m) = single_ob.as_object_mut() {
                        m.insert("tag".into(), json!("proxy"));
                    }
                    let single_cfg = if is_endpoint {
                        json!({
                            "endpoints": [single_ob],
                            "outbounds": [{ "type": "direct", "tag": "direct" }],
                            "route": { "final": "proxy" }
                        })
                    } else {
                        json!({
                            "outbounds": [single_ob, { "type": "direct", "tag": "direct" }],
                            "route": { "final": "proxy" }
                        })
                    };
                    if let Ok(raw_json) = serde_json::to_string(&single_cfg) {
                        let id = *next_id;
                        *next_id += 1;
                        out.push(Profile {
                            id,
                            name: tag,
                            group: group.into(),
                            protocol: ty.to_uppercase(),
                            address: server,
                            port,
                            raw: raw_json,
                            latency_ms: None,
                            test_result: None,
                            tx_bytes: 0,
                            rx_bytes: 0,
                            exit_ip: None,
                            exit_location: None,
                            unlocks: Vec::new(),
                            speed_mbps: None,
                        });
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }

        let id = *next_id;
        if let Ok(p) = parse_profile_input(trimmed, group, id) {
            *next_id += 1;
            return vec![p];
        }
    }

    let mut out = extract_profiles_from_lines(trimmed, group, next_id);
    if out.is_empty() {
        if let Ok(decoded) = decode_b64_utf8(trimmed) {
            out = extract_profiles_from_lines(&decoded, group, next_id);
        }
    }
    out
}

fn extract_all_proxy_outbounds(root: &Value) -> Vec<(bool, Value)> {
    let mut nodes = Vec::new();
    if let Some(arr) = root.get("outbounds").and_then(|x| x.as_array()) {
        for ob in arr {
            let ty = ob.get("type").and_then(|x| x.as_str()).unwrap_or("");
            if !ty.is_empty() && !matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest")
            {
                nodes.push((false, ob.clone()));
            }
        }
    }
    if let Some(arr) = root.get("endpoints").and_then(|x| x.as_array()) {
        for ep in arr {
            let ty = ep.get("type").and_then(|x| x.as_str()).unwrap_or("");
            if !ty.is_empty() {
                nodes.push((true, ep.clone()));
            }
        }
    }
    nodes
}

fn looks_like_share_link_token(s: &str) -> bool {
    s.starts_with("vless://")
        || s.starts_with("vmess://")
        || s.starts_with("trojan://")
        || s.starts_with("ss://")
        || s.starts_with("wg://")
        || s.starts_with("wireguard://")
        || s.starts_with("hy2://")
        || s.starts_with("hysteria2://")
        || s.starts_with("dnstt://")
        || s.starts_with("noizdns://")
        || s.starts_with("slipstream://")
        || strip_prefix_ascii_ci(s, "dnc://").is_some()
        || s.starts_with("dnst://")
        || strip_prefix_ascii_ci(s, "slipnet://").is_some()
}

fn extract_profiles_from_lines(text: &str, group: &str, next_id: &mut u64) -> Vec<Profile> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Ok(p) = parse_profile_input(l, group, *next_id) {
            *next_id += 1;
            out.push(p);
            continue;
        }
        // Fallback: extract embedded share links from pasted chat messages or space-separated lists
        for tok in l.split_whitespace() {
            let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';'));
            if looks_like_share_link_token(clean) {
                if let Ok(p) = parse_profile_input(clean, group, *next_id) {
                    *next_id += 1;
                    out.push(p);
                }
            }
        }
    }
    out
}

fn split_csv_lines(s: &str) -> Vec<String> {
    s.split(|c| c == ',' || c == '\n' || c == ';')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

/// Build a `sing-box` 1.11/1.12+ JSON outbound object from a share link (for both `rcore` and `sing-box`).
pub fn share_link_to_singbox_outbound(raw: &str) -> Result<Value> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("vmess://") {
        let js = decode_b64_utf8(rest)?;
        let v: Value = serde_json::from_str(&js)?;
        let server = v.get("add").and_then(|x| x.as_str()).unwrap_or("");
        let port = v
            .get("port")
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(443);
        let uuid = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
        let security = v.get("scy").and_then(|x| x.as_str()).unwrap_or("auto");
        let net = v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp");
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
        let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let tls = v.get("tls").and_then(|x| x.as_str()).unwrap_or("");
        let sni = v.get("sni").and_then(|x| x.as_str()).unwrap_or(host);

        let mut obj = Map::new();
        obj.insert("type".into(), json!("vmess"));
        obj.insert("tag".into(), json!("proxy"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        obj.insert("uuid".into(), json!(uuid));
        obj.insert("security".into(), json!(if security == "auto" { "aes-128-gcm" } else { security }));
        obj.insert("alter_id".into(), json!(0));
        if tls == "tls" {
            let mut tmap = Map::new();
            tmap.insert("enabled".into(), json!(true));
            if !sni.is_empty() {
                tmap.insert("server_name".into(), json!(sni));
            }
            obj.insert("tls".into(), Value::Object(tmap));
        }
        if let Some(tr) = build_singbox_transport(net, host, path, path) {
            obj.insert("transport".into(), tr);
        }
        return Ok(Value::Object(obj));
    }

    if let Some(rest) = t.strip_prefix("ss://") {
        let no_frag = rest.split('#').next().unwrap_or(rest);
        let main_part = no_frag.split('?').next().unwrap_or(no_frag);
        let (method, password, server, port) = if let Some((ui, hp)) = main_part.rsplit_once('@') {
            let (m, p) = if let Some((l, r)) = ui.split_once(':') {
                if l.contains("gcm") || l.contains("poly1305") {
                    (l.to_string(), percent_decode(r))
                } else {
                    let dec = decode_b64_utf8(&percent_decode(ui))?;
                    let (dm, dp) = dec.split_once(':').ok_or_else(|| anyhow!("bad ss userinfo"))?;
                    (dm.to_string(), dp.to_string())
                }
            } else {
                let dec = decode_b64_utf8(&percent_decode(ui))?;
                let (dm, dp) = dec.split_once(':').ok_or_else(|| anyhow!("bad ss userinfo"))?;
                (dm.to_string(), dp.to_string())
            };
            let (h, pt) = split_host_port(hp)?;
            (m, p, h, pt)
        } else {
            let dec = decode_b64_utf8(main_part.trim_end_matches('/'))?;
            let (ui, hp) = dec.rsplit_once('@').ok_or_else(|| anyhow!("bad legacy ss"))?;
            let (m, p) = ui.split_once(':').ok_or_else(|| anyhow!("bad legacy ss"))?;
            let (h, pt) = split_host_port(hp)?;
            (m.to_string(), p.to_string(), h, pt)
        };
        return Ok(json!({
            "type": "shadowsocks",
            "tag": "proxy",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }));
    }

    if t.starts_with("vless://") || t.starts_with("trojan://") {
        let is_trojan = t.starts_with("trojan://");
        let u = Url::parse(t)?;
        let cred = match u.password() {
            Some(p) => format!("{}:{}", percent_decode(u.username()), percent_decode(p)),
            None => percent_decode(u.username()),
        };
        let server = u.host_str().unwrap_or("").trim_matches(|c| c == '[' || c == ']');
        let port = u.port().unwrap_or(443);
        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let mut obj = Map::new();
        obj.insert("type".into(), json!(if is_trojan { "trojan" } else { "vless" }));
        obj.insert("tag".into(), json!("proxy"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        if is_trojan {
            obj.insert("password".into(), json!(cred));
        } else {
            obj.insert("uuid".into(), json!(cred));
            let flow = get("flow");
            if !flow.is_empty() {
                obj.insert("flow".into(), json!(flow));
            }
        }

        let sec = {
            let s = get("security").to_ascii_lowercase();
            if s.is_empty() {
                if is_trojan { "tls".into() } else { "none".into() }
            } else {
                s
            }
        };
        if sec == "tls" || sec == "reality" {
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".into(), json!(true));
            let sni = get("sni");
            if !sni.is_empty() {
                tls_obj.insert("server_name".into(), json!(sni));
            }
            let alpn: Vec<String> = get("alpn")
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect();
            if !alpn.is_empty() {
                tls_obj.insert("alpn".into(), json!(alpn));
            }
            if matches!(get("allowinsecure").as_str(), "1" | "true")
                || matches!(get("insecure").as_str(), "1" | "true")
            {
                tls_obj.insert("insecure".into(), json!(true));
            }
            let fp = get("fp");
            if !fp.is_empty() {
                tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            }
            if sec == "reality" {
                tls_obj.insert(
                    "reality".into(),
                    json!({
                        "enabled": true,
                        "public_key": get("pbk"),
                        "short_id": get("sid"),
                    }),
                );
            }
            obj.insert("tls".into(), Value::Object(tls_obj));
        }

        let net = get("type").to_ascii_lowercase();
        let sn = {
            let s = get("servicename");
            if s.is_empty() { get("path") } else { s }
        };
        if let Some(tr) = build_singbox_transport(&net, &get("host"), &get("path"), &sn) {
            obj.insert("transport".into(), tr);
        }
        return Ok(Value::Object(obj));
    }

    if t.starts_with("hy2://") || t.starts_with("hysteria2://") {
        let norm = t.strip_prefix("hy2://").map(|r| format!("hysteria2://{r}")).unwrap_or_else(|| t.to_string());
        let u = Url::parse(&norm)?;
        let pw = match u.password() {
            Some(p) => format!("{}:{}", percent_decode(u.username()), percent_decode(p)),
            None => percent_decode(u.username()),
        };
        let server = u.host_str().unwrap_or("").trim_matches(|c| c == '[' || c == ']');
        let port = u.port().unwrap_or(443);
        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let mut obj = Map::new();
        obj.insert("type".into(), json!("hysteria2"));
        obj.insert("tag".into(), json!("proxy"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        obj.insert("password".into(), json!(pw));
        if get("obfs").eq_ignore_ascii_case("salamander") {
            obj.insert(
                "obfs".into(),
                json!({ "type": "salamander", "password": get("obfs-password") }),
            );
        }
        let mut tls_obj = Map::new();
        tls_obj.insert("enabled".into(), json!(true));
        if !get("sni").is_empty() {
            tls_obj.insert("server_name".into(), json!(get("sni")));
        }
        if matches!(get("insecure").as_str(), "1" | "true") {
            tls_obj.insert("insecure".into(), json!(true));
        }
        obj.insert("tls".into(), Value::Object(tls_obj));
        return Ok(Value::Object(obj));
    }

    if t.starts_with("wg://") || t.starts_with("wireguard://") {
        let norm = t.strip_prefix("wg://").map(|r| format!("wireguard://{r}")).unwrap_or_else(|| t.to_string());
        let u = Url::parse(&norm)?;
        let priv_key = percent_decode(u.username());
        let server = u.host_str().unwrap_or("").trim_matches(|c| c == '[' || c == ']');
        let port = u.port().unwrap_or(51820);
        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let pub_key = {
            let a = get("publickey");
            if !a.is_empty() { a } else { get("pbk") }
        };
        let addrs: Vec<String> = get("address")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let addrs = if addrs.is_empty() { vec!["10.0.0.2/32".into()] } else { addrs };
        let mtu: u16 = get("mtu").parse().unwrap_or(1408);
        let mut obj = Map::new();
        obj.insert("type".into(), json!("wireguard"));
        obj.insert("tag".into(), json!("proxy"));
        obj.insert("server".into(), json!(server));
        obj.insert("server_port".into(), json!(port));
        obj.insert("local_address".into(), json!(addrs));
        obj.insert("private_key".into(), json!(priv_key));
        obj.insert("peer_public_key".into(), json!(pub_key));
        obj.insert("mtu".into(), json!(mtu));
        let psk = get("presharedkey");
        if !psk.is_empty() {
            obj.insert("pre_shared_key".into(), json!(psk));
        }
        let res = get("reserved");
        if !res.is_empty() {
            obj.insert("reserved".into(), json!(res));
        }
        return Ok(Value::Object(obj));
    }

    if strip_prefix_ascii_ci(t, "dnc://").is_some() {
        return dnc_link_to_outbound(t);
    }

    if t.starts_with("dnstt://")
        || t.starts_with("noizdns://")
        || t.starts_with("slipstream://")
        || t.starts_with("dnst://")
        || strip_prefix_ascii_ci(t, "slipnet://").is_some()
    {
        return dns_tunnel_link_to_outbound(t);
    }

    bail!("unsupported share link for sing-box/rcore config generation")
}

fn dnc_link_to_outbound(raw: &str) -> Result<Value> {
    let rest = strip_prefix_ascii_ci(raw.trim(), "dnc://")
        .ok_or_else(|| anyhow!("expected dnc:// link"))?;
    let no_frag = rest.split_once('#').map(|(a, _)| a).unwrap_or(rest);
    let (authority, query_opt) = match no_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (no_frag, None),
    };
    let authority = authority.trim().trim_end_matches('/');
    let (userinfo_pk, host_part) = match authority.split_once('@') {
        Some((u, h)) => (percent_decode(u).trim().to_string(), h),
        None => (String::new(), authority),
    };

    let mut params: HashMap<String, String> = HashMap::new();
    if let Some(q) = query_opt {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            params.insert(k.to_ascii_lowercase(), v.into_owned());
        }
    }
    let get = |k: &str| params.get(k).cloned().unwrap_or_default();
    let get_bool = |keys: &[&str]| -> bool {
        keys.iter().any(|k| {
            matches!(
                params.get(*k).map(|s| s.trim().to_ascii_lowercase()).as_deref(),
                Some("1" | "true" | "yes" | "on")
            )
        })
    };

    let mut domains: Vec<String> = host_part
        .split(',')
        .map(|d| {
            let d = percent_decode(d);
            let d = d.trim().trim_end_matches('/');
            d.strip_suffix(":53").unwrap_or(d).trim_matches('.').to_string()
        })
        .filter(|d| !d.is_empty())
        .collect();
    for extra in [get("domains"), get("domain")] {
        for d in extra.split(',') {
            let clean = d.trim().trim_matches('.').to_string();
            if !clean.is_empty() && !domains.contains(&clean) {
                domains.push(clean);
            }
        }
    }
    if domains.is_empty() {
        bail!("dnc:// link missing delegated domain(s)");
    }

    let pubkey = if !userinfo_pk.is_empty() {
        userinfo_pk
    } else {
        let p1 = get("pubkey");
        if !p1.is_empty() {
            p1
        } else {
            let p2 = get("pk");
            if !p2.is_empty() { p2 } else { get("public_key") }
        }
    };
    if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("DNC Server Public Key must be 64 hex characters (32 bytes)");
    }

    let psk = get("psk").trim().to_string();
    if !psk.is_empty() && (psk.len() != 64 || !psk.bytes().all(|b| b.is_ascii_hexdigit())) {
        bail!("DNC PSK must be 64 hex characters (32 bytes)");
    }

    let direct = get("direct").trim().to_string();
    let tcp_resolver = {
        let t1 = get("tcp_resolver");
        let t2 = if !t1.is_empty() { t1 } else { get("tcp-resolver") };
        let t3 = if !t2.is_empty() { t2 } else { get("tcp") };
        t3.trim().to_string()
    };
    let scan: Vec<String> = get("scan")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let hunt = get_bool(&["hunt"]) || !scan.is_empty();
    let pps: f64 = get("pps")
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 10.0)
        .unwrap_or(300.0);
    let cache = get("cache").trim().to_string();

    let res_raw = {
        let r = get("resolvers");
        if !r.is_empty() { r } else { get("resolver") }
    };
    let mut resolvers: Vec<String> = res_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if resolvers.is_empty() && direct.is_empty() && tcp_resolver.is_empty() && !hunt {
        resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
    }

    let carrier = match get("carrier").trim().to_ascii_lowercase().as_str() {
        "" | "txt" | "txt-bin" | "txt_bin" => "txt",
        "txt-ascii" | "txt_ascii" | "ascii" => "txt-ascii",
        "aaaa" => "aaaa",
        "a" => "a",
        other => bail!("unsupported DNC carrier '{other}' (expected txt, txt-ascii, aaaa, or a)"),
    };
    let stealth = get_bool(&["stealth"]);
    let full_tag = get_bool(&["full_tag", "full-tag", "fulltag"]);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("dnc"));
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("domains".into(), json!(domains));
    obj.insert("pubkey".into(), json!(pubkey));
    if !resolvers.is_empty() {
        obj.insert("resolvers".into(), json!(resolvers));
    }
    if !direct.is_empty() {
        obj.insert("direct".into(), json!(direct));
    }
    if !tcp_resolver.is_empty() {
        obj.insert("tcp_resolver".into(), json!(tcp_resolver));
    }
    if !psk.is_empty() {
        obj.insert("psk".into(), json!(psk));
    }
    if carrier != "txt" {
        obj.insert("carrier".into(), json!(carrier));
    }
    if stealth {
        obj.insert("stealth".into(), json!(true));
    }
    if full_tag {
        obj.insert("full_tag".into(), json!(true));
    }
    if hunt {
        obj.insert("hunt".into(), json!(true));
    }
    if !scan.is_empty() {
        obj.insert("scan".into(), json!(scan));
    }
    if (pps - 300.0).abs() > f64::EPSILON {
        obj.insert("pps".into(), json!(pps));
    }
    if !cache.is_empty() {
        obj.insert("cache".into(), json!(cache));
    }
    Ok(Value::Object(obj))
}

fn dns_tunnel_link_to_outbound(raw: &str) -> Result<Value> {
    let t = raw.trim();

    // Unwrap slipnet:// Base64 pipe-delimited (v1..v30+), JSON, or embedded URI
    if let Some(rest) = strip_prefix_ascii_ci(t, "slipnet://") {
        let (b64_part, frag) = match rest.split_once('#') {
            Some((a, b)) => (a.trim(), Some(percent_decode(b))),
            None => (rest.trim(), None),
        };
        let dec = decode_b64_utf8(b64_part)?;
        let dt = dec.trim();
        if dt.starts_with("dnst://")
            || dt.starts_with("dnstt://")
            || dt.starts_with("noizdns://")
            || dt.starts_with("slipstream://")
        {
            return dns_tunnel_link_to_outbound(dt);
        }
        if dt.starts_with("vless://")
            || dt.starts_with("vmess://")
            || dt.starts_with("trojan://")
            || dt.starts_with("ss://")
        {
            return share_link_to_singbox_outbound(dt);
        }
        if let Some(parsed) = parse_slipnet_pipe(dt, frag.as_deref())? {
            return Ok(parsed.outbound);
        }
        let v: Value = serde_json::from_str(dt)?;
        let str_any = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
                    let s = s.trim();
                    if !s.is_empty() {
                        return s.to_string();
                    }
                }
            }
            String::new()
        };
        let domain = str_any(&["domain", "tunnelDomain", "tunnel_domain", "server", "host"]);
        let ttype = str_any(&["tunnelType", "tunnel_type", "tunnel", "type", "protocol", "mode"])
            .to_ascii_lowercase();
        let mut resolvers: Vec<String> = Vec::new();
        for key in ["resolvers", "dnsResolvers", "dns_resolvers", "resolver", "dnsServer", "dns_server"] {
            if let Some(val) = v.get(key) {
                match val {
                    Value::String(s) => {
                        for item in s.split(',') {
                            let s = item.trim();
                            if !s.is_empty() {
                                resolvers.push(s.to_string());
                            }
                        }
                    }
                    Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let s = s.trim();
                                if !s.is_empty() {
                                    resolvers.push(s.to_string());
                                }
                            } else if let Some(robj) = item.as_object() {
                                if let Some(host) = robj.get("host").and_then(|x| x.as_str()) {
                                    let port = robj.get("port").and_then(|x| x.as_u64()).unwrap_or(53);
                                    resolvers.push(format!("{host}:{port}"));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if resolvers.is_empty() {
            resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
        }
        let mut obj = Map::new();
        obj.insert("tag".into(), json!("proxy"));
        obj.insert("domain".into(), json!(domain));
        obj.insert("resolvers".into(), json!(resolvers));
        let doh = str_any(&["doh", "dohUrl", "doh_url"]);
        if !doh.is_empty() {
            obj.insert("doh".into(), json!(doh));
        }
        let dot = str_any(&["dot", "dotServer", "dot_server"]);
        if !dot.is_empty() {
            obj.insert("dot".into(), json!(dot));
        }
        let user = str_any(&["socksUsername", "socks_username", "username", "user"]);
        if !user.is_empty() {
            obj.insert("username".into(), json!(user));
        }
        let pass = str_any(&["socksPassword", "socks_password", "password", "pass"]);
        if !pass.is_empty() {
            obj.insert("password".into(), json!(pass));
        }
        let backend = str_any(&["backend", "proxyType"]).to_ascii_lowercase();
        if !backend.is_empty() && backend != "socks" {
            obj.insert("backend".into(), json!(backend));
        }

        if ttype.contains("slipstream") || ttype.contains("quic") {
            obj.insert("type".into(), json!("slipstream"));
            let sni = str_any(&["sni", "serverName", "server_name"]);
            if !sni.is_empty() {
                obj.insert("sni".into(), json!(sni));
            }
            let insecure = v
                .get("insecure")
                .or_else(|| v.get("allowInsecure"))
                .and_then(|x| x.as_bool())
                .unwrap_or(true);
            obj.insert("insecure".into(), json!(insecure));
        } else {
            obj.insert("type".into(), json!("dnstt"));
            let pubkey = str_any(&["pubkey", "publicKey", "public_key", "dnsttPublicKey", "dnstt_public_key"]);
            obj.insert("pubkey".into(), json!(pubkey));
            if ttype.contains("noiz")
                || v.get("noiz").or_else(|| v.get("noizdns")).and_then(|x| x.as_bool()).unwrap_or(false)
            {
                obj.insert("noiz".into(), json!(true));
            }
            if let Some(cid) = v.get("clientIdSize").or_else(|| v.get("client_id_size")).and_then(|x| x.as_u64()) {
                obj.insert("client_id_size".into(), json!(cid));
            }
            if let Some(mtu) = v.get("mtu").and_then(|x| x.as_u64()) {
                obj.insert("mtu".into(), json!(mtu));
            }
        }
        return Ok(Value::Object(obj));
    }

    let is_noiz_scheme = t.starts_with("noizdns://");
    let norm = if let Some(rest) = t.strip_prefix("noizdns://") {
        format!("dnstt://{rest}")
    } else {
        t.to_string()
    };
    let u = Url::parse(&norm)?;
    let domain = u
        .host_str()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']' || c == '.')
        .to_string();
    let params: HashMap<String, String> = u
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let get = |k: &str| params.get(k).cloned().unwrap_or_default();

    let mut resolvers: Vec<String> = Vec::new();
    for (k, v) in u.query_pairs() {
        if matches!(k.to_ascii_lowercase().as_str(), "resolver" | "resolvers" | "dns" | "dns_server") {
            for item in v.split(',') {
                let s = item.trim();
                if !s.is_empty() {
                    resolvers.push(s.to_string());
                }
            }
        }
    }
    if resolvers.is_empty() {
        resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
    }

    let (is_slipstream, path_noiz, path_backend) = if t.starts_with("slipstream://") {
        (true, false, String::new())
    } else if t.starts_with("dnst://") {
        let segs: Vec<String> = u
            .path_segments()
            .map(|it| it.filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase()).collect())
            .unwrap_or_default();
        let tr = segs.first().map(|s| s.as_str()).unwrap_or("dnstt");
        let bk = segs.get(1).cloned().unwrap_or_default();
        (tr == "slipstream" || tr == "quic", tr == "noizdns", bk)
    } else {
        (false, is_noiz_scheme, String::new())
    };

    let mut obj = Map::new();
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("domain".into(), json!(domain));
    obj.insert("resolvers".into(), json!(resolvers));
    if !get("doh").is_empty() {
        obj.insert("doh".into(), json!(get("doh")));
    }
    if !get("dot").is_empty() {
        obj.insert("dot".into(), json!(get("dot")));
    }
    let user = if !get("user").is_empty() { get("user") } else { get("username") };
    if !user.is_empty() {
        obj.insert("username".into(), json!(user));
    }
    let pass = if !get("password").is_empty() { get("password") } else { get("pass") };
    if !pass.is_empty() {
        obj.insert("password".into(), json!(pass));
    }
    let backend = if !path_backend.is_empty() { path_backend } else { get("backend") };
    if !backend.is_empty() && backend != "socks" {
        obj.insert("backend".into(), json!(backend));
    }

    if is_slipstream {
        obj.insert("type".into(), json!("slipstream"));
        if !get("sni").is_empty() {
            obj.insert("sni".into(), json!(get("sni")));
        }
        let insecure = !matches!(get("insecure").as_str(), "0" | "false" | "no");
        obj.insert("insecure".into(), json!(insecure));
    } else {
        obj.insert("type".into(), json!("dnstt"));
        let mut pubkey = get("pubkey");
        if pubkey.is_empty() {
            pubkey = get("publickey");
        }
        if pubkey.is_empty() {
            pubkey = get("pbk");
        }
        if pubkey.is_empty() && !u.username().is_empty() {
            pubkey = percent_decode(u.username());
        }
        obj.insert("pubkey".into(), json!(pubkey));
        if path_noiz
            || matches!(get("noiz").as_str(), "1" | "true" | "yes")
            || matches!(get("noizdns").as_str(), "1" | "true" | "yes")
        {
            obj.insert("noiz".into(), json!(true));
        }
        if let Ok(cid) = get("clientid-size").parse::<u64>().or_else(|_| get("client_id_size").parse::<u64>()) {
            obj.insert("client_id_size".into(), json!(cid));
        }
        if let Ok(mtu) = get("mtu").parse::<u64>() {
            obj.insert("mtu".into(), json!(mtu));
        }
    }

    Ok(Value::Object(obj))
}

fn build_singbox_transport(net: &str, host: &str, path: &str, service_name: &str) -> Option<Value> {
    match net {
        "ws" | "websocket" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            if !path.is_empty() {
                tr.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                tr.insert("headers".into(), json!({ "Host": host }));
            }
            Some(Value::Object(tr))
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            if !path.is_empty() {
                tr.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                tr.insert("host".into(), json!(host));
            }
            Some(Value::Object(tr))
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": service_name,
        })),
        _ => None,
    }
}

/// Generate a complete runtime config JSON for the selected `CoreEngine`
/// (`rcore` [Recommended], `sing-box`, or `xray`).
pub fn generate_runtime_config(profile: &Profile, settings: &GuiSettings) -> Result<String> {
    match settings.core {
        CoreEngine::Rcore | CoreEngine::SingBox => generate_singbox_runtime_config(profile, settings),
        CoreEngine::Xray => generate_xray_runtime_config(profile, settings),
    }
}

fn build_gui_singbox_inbounds(settings: &GuiSettings) -> Vec<Value> {
    let listen = settings.listen_host();
    let mut inbounds = Vec::new();
    if settings.socks_port == settings.http_port {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": listen,
            "listen_port": settings.socks_port,
        }));
    } else {
        inbounds.push(json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": listen,
            "listen_port": settings.socks_port,
        }));
        // Use `mixed` on `http_port` so both HTTP/HTTPS proxy and SOCKS5 clients
        // (including Telegram / browsers / Windows System Proxy) work seamlessly on it.
        inbounds.push(json!({
            "type": "mixed",
            "tag": "http-in",
            "listen": listen,
            "listen_port": settings.http_port,
        }));
    }
    if settings.system_tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "rcore0",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1500,
            "auto_route": true,
            "strict_route": true,
        }));
    }
    inbounds
}

fn build_gui_singbox_route(settings: &GuiSettings) -> Value {
    build_gui_singbox_route_for_tag(settings, "proxy")
}

fn build_gui_singbox_route_for_tag(settings: &GuiSettings, proxy_tag: &str) -> Value {
    let mut rules = vec![json!({ "action": "sniff" })];
    if settings.system_tun {
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    }

    let block_domains = split_csv_lines(&settings.custom_block_domains);
    if !block_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": block_domains,
            "action": "reject",
        }));
    }
    let direct_domains = split_csv_lines(&settings.custom_direct_domains);
    if !direct_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": direct_domains,
            "action": "route",
            "outbound": "direct",
        }));
    }
    let proxy_domains = split_csv_lines(&settings.custom_proxy_domains);
    if !proxy_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": proxy_domains,
            "action": "route",
            "outbound": proxy_tag,
        }));
    }

    let mut rule_sets = Vec::new();
    let final_ob = match settings.routing_mode {
        RoutingMode::RuleBypassIran => {
            rules.push(json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": "direct",
            }));
            rules.push(json!({
                "rule_set": ["geoip-ir", "geosite-ir"],
                "action": "route",
                "outbound": "direct",
            }));
            rule_sets.push(json!({
                "type": "remote",
                "tag": "geoip-ir",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
                "download_detour": proxy_tag,
            }));
            rule_sets.push(json!({
                "type": "remote",
                "tag": "geosite-ir",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
                "download_detour": proxy_tag,
            }));
            proxy_tag
        }
        RoutingMode::RuleBypassLan => {
            rules.push(json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": "direct",
            }));
            proxy_tag
        }
        RoutingMode::Global => proxy_tag,
        RoutingMode::Direct => "direct",
    };

    let mut route = Map::new();
    if settings.system_tun {
        route.insert("auto_detect_interface".into(), json!(true));
    }
    route.insert("rules".into(), Value::Array(rules));
    if !rule_sets.is_empty() {
        route.insert("rule_set".into(), Value::Array(rule_sets));
    }
    route.insert("final".into(), json!(final_ob));
    Value::Object(route)
}

fn generate_singbox_runtime_config(profile: &Profile, settings: &GuiSettings) -> Result<String> {
    let inbounds = build_gui_singbox_inbounds(settings);

    // If profile is already raw sing-box JSON, ALWAYS replace `inbounds` with the GUI's
    // configured SOCKS/HTTP(Mixed)/TUN ports so HTTP & System Proxy always match GUI settings.
    if profile.raw.trim().starts_with('{') {
        let mut root: Value = serde_json::from_str(profile.raw.trim())?;
        let core_log_level = effective_core_log_level(&settings.log_level);
        if let Some(obj) = root.as_object_mut() {
            obj.insert(
                "log".into(),
                json!({ "level": core_log_level, "timestamp": true }),
            );
            obj.insert("inbounds".into(), Value::Array(inbounds));

            if settings.system_tun && !obj.contains_key("dns") {
                obj.insert(
                    "dns".into(),
                    json!({
                        "servers": [
                            { "tag": "remote-dns", "type": "tcp", "server": "1.1.1.1", "detour": "proxy" },
                            { "tag": "local-dns", "type": "udp", "server": "1.1.1.1" }
                        ],
                        "final": "remote-dns",
                    }),
                );
            }

            // Always apply GUI routing mode (default: Global Proxy, so embedded IR-bypass
            // or third-party sing-box route rules are disabled by default unless the user
            // explicitly enables a bypass routing mode in Proxy -> Routing Rules).
            let proxy_tag = obj
                .get("outbounds")
                .and_then(|o| o.as_array())
                .and_then(|a| {
                    a.iter().find_map(|x| {
                        let ty = x.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if !ty.is_empty()
                            && !matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest")
                        {
                            x.get("tag").and_then(|t| t.as_str()).map(String::from)
                        } else {
                            None
                        }
                    })
                })
                .or_else(|| {
                    obj.get("endpoints")
                        .and_then(|e| e.as_array())
                        .and_then(|a| a.first())
                        .and_then(|x| x.get("tag"))
                        .and_then(|t| t.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "proxy".into());

            // Ensure a `direct` outbound exists if GUI routing rules reference it
            if matches!(
                settings.routing_mode,
                RoutingMode::RuleBypassIran | RoutingMode::RuleBypassLan | RoutingMode::Direct
            ) || !settings.custom_direct_domains.trim().is_empty()
            {
                if let Some(arr) = obj.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                    let has_direct = arr
                        .iter()
                        .any(|x| x.get("tag").and_then(|t| t.as_str()) == Some("direct"));
                    if !has_direct {
                        arr.push(json!({ "type": "direct", "tag": "direct" }));
                    }
                }
            }

            obj.insert(
                "route".into(),
                build_gui_singbox_route_for_tag(settings, &proxy_tag),
            );
        }
        return Ok(serde_json::to_string_pretty(&root)?);
    }

    let proxy_ob = share_link_to_singbox_outbound(&profile.raw)?;
    let outbounds = vec![
        proxy_ob,
        json!({ "type": "direct", "tag": "direct" }),
    ];

    let core_log_level = effective_core_log_level(&settings.log_level);
    let mut root = Map::new();
    root.insert(
        "log".into(),
        json!({ "level": core_log_level, "timestamp": true }),
    );
    if settings.system_tun {
        root.insert(
            "dns".into(),
            json!({
                "servers": [
                    { "tag": "remote-dns", "type": "tcp", "server": "1.1.1.1", "detour": "proxy" },
                    { "tag": "local-dns", "type": "udp", "server": "1.1.1.1" }
                ],
                "final": "remote-dns",
            }),
        );
    }
    root.insert("inbounds".into(), Value::Array(inbounds));
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert("route".into(), build_gui_singbox_route(settings));

    Ok(serde_json::to_string_pretty(&Value::Object(root))?)
}

fn generate_xray_runtime_config(profile: &Profile, settings: &GuiSettings) -> Result<String> {
    if settings.system_tun {
        bail!("System TUN is not supported by xray core directly; switch core to 'rcore (Recommended)' or 'sing-box', or turn off System TUN");
    }
    let listen = settings.listen_host();
    let sb_ob = share_link_to_singbox_outbound(&profile.raw)?;
    let ty = sb_ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let server = sb_ob.get("server").and_then(|v| v.as_str()).unwrap_or("");
    let port = sb_ob.get("server_port").and_then(|v| v.as_u64()).unwrap_or(443);

    let xray_proxy = match ty {
        "vless" => {
            let uuid = sb_ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let flow = sb_ob.get("flow").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": server,
                        "port": port,
                        "users": [{ "id": uuid, "encryption": "none", "flow": flow }]
                    }]
                },
                "streamSettings": build_xray_stream_settings(&sb_ob),
            })
        }
        "vmess" => {
            let uuid = sb_ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let security = sb_ob.get("security").and_then(|v| v.as_str()).unwrap_or("auto");
            json!({
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": server,
                        "port": port,
                        "users": [{ "id": uuid, "alterId": 0, "security": security }]
                    }]
                },
                "streamSettings": build_xray_stream_settings(&sb_ob),
            })
        }
        "trojan" => {
            let password = sb_ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{ "address": server, "port": port, "password": password }]
                },
                "streamSettings": build_xray_stream_settings(&sb_ob),
            })
        }
        "shadowsocks" => {
            let method = sb_ob.get("method").and_then(|v| v.as_str()).unwrap_or("aes-128-gcm");
            let password = sb_ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{ "address": server, "port": port, "method": method, "password": password }]
                }
            })
        }
        other => bail!("xray core adapter does not support '{other}' links yet; switch core to 'rcore (Recommended)'"),
    };

    let mut rules = Vec::new();
    let block_domains = split_csv_lines(&settings.custom_block_domains);
    if !block_domains.is_empty() {
        rules.push(json!({ "type": "field", "domain": block_domains, "outboundTag": "block" }));
    }
    let direct_domains = split_csv_lines(&settings.custom_direct_domains);
    if !direct_domains.is_empty() {
        rules.push(json!({ "type": "field", "domain": direct_domains, "outboundTag": "direct" }));
    }
    let proxy_domains = split_csv_lines(&settings.custom_proxy_domains);
    if !proxy_domains.is_empty() {
        rules.push(json!({ "type": "field", "domain": proxy_domains, "outboundTag": "proxy" }));
    }
    match settings.routing_mode {
        RoutingMode::RuleBypassIran => {
            rules.push(json!({ "type": "field", "ip": ["geoip:private", "geoip:ir"], "outboundTag": "direct" }));
            rules.push(json!({ "type": "field", "domain": ["geosite:ir"], "outboundTag": "direct" }));
        }
        RoutingMode::RuleBypassLan => {
            rules.push(json!({ "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" }));
        }
        RoutingMode::Global => {}
        RoutingMode::Direct => {
            rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": "direct" }));
        }
    }

    let core_log_level = effective_core_log_level(&settings.log_level);
    let xray_cfg = json!({
        "log": { "loglevel": core_log_level },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": listen,
                "port": settings.socks_port,
                "protocol": "socks",
                "settings": { "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            },
            {
                "tag": "http-in",
                "listen": listen,
                "port": settings.http_port,
                "protocol": "http",
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            }
        ],
        "outbounds": [
            xray_proxy,
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    });
    Ok(serde_json::to_string_pretty(&xray_cfg)?)
}

fn build_xray_stream_settings(sb_ob: &Value) -> Value {
    let mut ss = Map::new();
    let tr_type = sb_ob
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    ss.insert("network".into(), json!(tr_type));
    if tr_type == "ws" {
        let path = sb_ob["transport"].get("path").and_then(|v| v.as_str()).unwrap_or("/");
        let host = sb_ob["transport"]
            .get("headers")
            .and_then(|h| h.get("Host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        ss.insert("wsSettings".into(), json!({ "path": path, "headers": { "Host": host } }));
    } else if tr_type == "grpc" {
        let sn = sb_ob["transport"].get("service_name").and_then(|v| v.as_str()).unwrap_or("");
        ss.insert("grpcSettings".into(), json!({ "serviceName": sn }));
    } else if tr_type == "httpupgrade" {
        let path = sb_ob["transport"].get("path").and_then(|v| v.as_str()).unwrap_or("/");
        let host = sb_ob["transport"].get("host").and_then(|v| v.as_str()).unwrap_or("");
        ss.insert("httpupgradeSettings".into(), json!({ "path": path, "host": host }));
    }

    if let Some(tls) = sb_ob.get("tls") {
        if tls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            let sni = tls.get("server_name").and_then(|v| v.as_str()).unwrap_or("");
            let fp = tls
                .get("utls")
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            if tls
                .get("reality")
                .and_then(|r| r.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                ss.insert("security".into(), json!("reality"));
                ss.insert(
                    "realitySettings".into(),
                    json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": tls["reality"].get("public_key").and_then(|v| v.as_str()).unwrap_or(""),
                        "shortId": tls["reality"].get("short_id").and_then(|v| v.as_str()).unwrap_or(""),
                    }),
                );
            } else {
                ss.insert("security".into(), json!("tls"));
                ss.insert(
                    "tlsSettings".into(),
                    json!({
                        "serverName": sni,
                        "allowInsecure": tls.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false),
                    }),
                );
            }
        }
    }
    Value::Object(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_singbox_and_xray_configs_from_vless_link() {
        let link = "vless://00000000-0000-4000-8000-000000000001@proxy.example.com:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234&flow=xtls-rprx-vision&fp=firefox#TestNode";
        let prof = parse_profile_input(link, "Local", 1).unwrap();
        assert_eq!(prof.protocol, "VLESS");
        assert_eq!(prof.name, "TestNode");

        let mut settings = GuiSettings::default();
        settings.core = CoreEngine::Rcore;
        settings.system_tun = true;
        // Default routing mode is Global (no IR bypass rules by default)
        let sb_default = generate_runtime_config(&prof, &settings).unwrap();
        assert!(sb_default.contains("\"type\": \"tun\""));
        assert!(!sb_default.contains("\"geoip-ir\""));

        // Opt-in IR bypass emits geoip-ir / geosite-ir rules
        settings.routing_mode = RoutingMode::RuleBypassIran;
        let sb_json = generate_runtime_config(&prof, &settings).unwrap();
        assert!(sb_json.contains("\"geoip-ir\""));

        settings.core = CoreEngine::Xray;
        settings.system_tun = false;
        let xray_json = generate_runtime_config(&prof, &settings).unwrap();
        assert!(xray_json.contains("\"protocol\": \"vless\""));
        assert!(xray_json.contains("\"geoip:ir\""));
    }

    #[test]
    fn parses_multi_node_singbox_json_subscription() {
        let sub_json = r#"{
            "outbounds": [
                { "type": "selector", "tag": "proxy", "outbounds": ["node-1", "node-2"] },
                { "type": "vless", "tag": "node-1", "server": "a.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001" },
                { "type": "trojan", "tag": "node-2", "server": "b.example.com", "server_port": 8443, "password": "secret" },
                { "type": "direct", "tag": "direct" }
            ]
        }"#;
        let mut next_id = 1;
        let nodes = parse_bulk_profiles(sub_json, "SubA", &mut next_id);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "node-1");
        assert_eq!(nodes[0].protocol, "VLESS");
        assert_eq!(nodes[1].name, "node-2");
        assert_eq!(nodes[1].protocol, "TROJAN");

        let cfg = generate_runtime_config(&nodes[0], &GuiSettings::default()).unwrap();
        assert!(cfg.contains("\"type\": \"socks\""));
        assert!(cfg.contains("\"type\": \"mixed\""));
        assert!(cfg.contains("\"tag\": \"http-in\""));
    }

    #[test]
    fn raw_singbox_json_profile_uses_gui_configured_ports() {
        let provider_json = r#"{
            "inbounds": [
                { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"] },
                { "type": "mixed", "tag": "old-mixed", "listen": "127.0.0.1", "listen_port": 2080 }
            ],
            "outbounds": [
                { "type": "vless", "tag": "proxy", "server": "a.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "proxy" }
        }"#;
        let prof = parse_profile_input(provider_json, "Sub1", 1).unwrap();
        let mut settings = GuiSettings::default();
        settings.socks_port = 1080;
        settings.http_port = 8080;
        settings.system_tun = false;

        let cfg = generate_runtime_config(&prof, &settings).unwrap();
        assert!(!cfg.contains("\"type\": \"tun\""));
        assert!(!cfg.contains("2080"));
        assert!(cfg.contains("\"listen_port\": 1080"));
        assert!(cfg.contains("\"listen_port\": 8080"));
        assert!(cfg.contains("\"type\": \"mixed\""));
    }

    #[test]
    fn parses_and_generates_config_for_slipnet_v30_pipe_links_on_paste() {
        let pk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let dnstt_pipe = format!(
            "30|dnstt|@Demo|d.example.com|198.51.100.1:53:0,198.51.100.2:53:0|0|5000|bbr|1080|127.0.0.1|0|{pk}|user1|pass1|0|||22|0|127.0.0.1|0||tcp|password"
        );
        let ss_pipe = "30|ss|@Demo|t.example.com|198.51.100.3:53:0|0|5000|bbr|1080|127.0.0.1|0||user2|pass2|0|||22|0|127.0.0.1|0||udp|password";
        let mut vay = vec![""; 50];
        vay[0] = "30";
        vay[1] = "vaydns";
        vay[2] = "@Demo";
        vay[3] = "v.example.com";
        vay[4] = "198.51.100.4:53:0";
        vay[11] = pk;
        vay[12] = "user3";
        vay[13] = "pass3";
        vay[22] = "tcp";
        vay[41] = "1";

        let clipboard_text = format!(
            "Here are configs:\nslipnet://{}\n\nslipnet://{}\n\nslipnet://{}",
            STANDARD.encode(dnstt_pipe),
            STANDARD.encode(ss_pipe),
            STANDARD.encode(vay.join("|")),
        );

        let mut next_id = 1;
        let profiles = parse_bulk_profiles(&clipboard_text, "Local", &mut next_id);
        assert_eq!(profiles.len(), 3);
        assert_eq!(profiles[0].protocol, "DNSTT");
        assert_eq!(profiles[0].address, "d.example.com");
        assert_eq!(profiles[1].protocol, "Slipstream");
        assert_eq!(profiles[1].address, "t.example.com");
        assert_eq!(profiles[2].protocol, "VayDNS");
        assert_eq!(profiles[2].address, "v.example.com");

        let settings = GuiSettings::default();
        let cfg_dnstt = generate_runtime_config(&profiles[0], &settings).unwrap();
        assert!(cfg_dnstt.contains("\"type\": \"dnstt\""));
        assert!(cfg_dnstt.contains("tcp://198.51.100.1:53"));
        assert!(cfg_dnstt.contains("\"username\": \"user1\""));

        let cfg_ss = generate_runtime_config(&profiles[1], &settings).unwrap();
        assert!(cfg_ss.contains("\"type\": \"slipstream\""));
        assert!(cfg_ss.contains("198.51.100.3:53"));
        assert!(cfg_ss.contains("\"username\": \"user2\""));

        let cfg_vay = generate_runtime_config(&profiles[2], &settings).unwrap();
        assert!(cfg_vay.contains("\"type\": \"dnstt\""));
        assert!(cfg_vay.contains("tcp://198.51.100.4:53"));
        assert!(cfg_vay.contains("\"username\": \"user3\""));

        // Tor / WebTunnel snowflake slipnet:// v28 link + slipnet-bundle-enc:// decryption
        let wt_bridges = "webtunnel [2001:db8:1::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example.com/secret ver=0.0.5";
        let mut sf = vec![String::new(); 30];
        sf[0] = "28".into();
        sf[1] = "snowflake".into();
        sf[2] = "@TorNode".into();
        sf[26] = STANDARD.encode(wt_bridges);
        let tor_link = format!("slipnet://{}", STANDARD.encode(sf.join("|")));

        let tor_profs = parse_bulk_profiles(&tor_link, "Local", &mut next_id);
        assert_eq!(tor_profs.len(), 1);
        assert_eq!(tor_profs[0].protocol, "Tor");
        assert_eq!(tor_profs[0].address, "bridge.example.com");
        let cfg_tor = generate_runtime_config(&tor_profs[0], &settings).unwrap();
        assert!(cfg_tor.contains("\"type\": \"tor\""));
        assert!(cfg_tor.contains("bridge.example.com/secret"));

        // slipnet-bundle-enc:// roundtrip
        let salt = [0x33u8; 16];
        let iv = [0x44u8; 12];
        let key = pbkdf2_hmac_sha256_32(b"my-bundle-pw", &salt, 600_000);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher.encrypt((&iv).into(), tor_link.as_bytes()).unwrap();
        let mut blob = Vec::with_capacity(1 + 16 + 12 + ct.len());
        blob.push(0x01);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ct);
        let enc_uri = format!("slipnet-bundle-enc://{}", STANDARD.encode(&blob));
        assert_eq!(find_slipnet_bundle_enc_uri(&enc_uri).as_deref(), Some(enc_uri.as_str()));
        let dec = decrypt_slipnet_bundle(&enc_uri, "my-bundle-pw").unwrap();
        assert_eq!(dec, tor_link);
        assert!(decrypt_slipnet_bundle(&enc_uri, "wrong").is_err());
    }

    #[test]
    fn profile_editor_roundtrips_vless_dnstt_slipstream_and_tor() {
        let pk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. VLESS REALITY edit
        let vless = "vless://00000000-0000-4000-8000-000000000001@old.example.com:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234&flow=xtls-rprx-vision&fp=firefox#OldName";
        let mut p1 = parse_profile_input(vless, "Local", 1).unwrap();
        let mut ed1 = ProfileEditor::from_profile(&p1);
        assert_eq!(ed1.protocol, EditorProtocol::Vless);
        assert_eq!(ed1.address, "old.example.com");
        assert_eq!(ed1.sni, "www.example.com");
        ed1.name = "NewName".into();
        ed1.address = "new.example.com".into();
        ed1.port = "8443".into();
        ed1.sni = "cdn.example.com".into();
        ed1.apply_to_profile(&mut p1).unwrap();
        assert_eq!(p1.name, "NewName");
        assert_eq!(p1.address, "new.example.com");
        assert_eq!(p1.port, 8443);
        let cfg1 = generate_runtime_config(&p1, &GuiSettings::default()).unwrap();
        assert!(cfg1.contains("\"server\": \"new.example.com\""));
        assert!(cfg1.contains("\"server_port\": 8443"));
        assert!(cfg1.contains("\"server_name\": \"cdn.example.com\""));

        // 2. SlipNet v30 DNSTT (TCP DNS) edit
        let dnstt_pipe = format!(
            "30|dnstt|@Old|d.example.com|198.51.100.1:53:0|0|5000|bbr|1080|127.0.0.1|0|{pk}|alice|pw1|0|||22|0|127.0.0.1|0||tcp|password"
        );
        let mut p2 = parse_profile_input(&format!("slipnet://{}", STANDARD.encode(dnstt_pipe)), "Local", 2).unwrap();
        let mut ed2 = ProfileEditor::from_profile(&p2);
        assert_eq!(ed2.protocol, EditorProtocol::Dnstt);
        assert_eq!(ed2.resolvers, "tcp://198.51.100.1:53");
        assert_eq!(ed2.username, "alice");
        ed2.resolvers = "tcp://198.51.100.9:53, tcp://198.51.100.10:53".into();
        ed2.noiz = true;
        ed2.apply_to_profile(&mut p2).unwrap();
        assert_eq!(p2.protocol, "NoizDNS");
        let cfg2 = generate_runtime_config(&p2, &GuiSettings::default()).unwrap();
        assert!(cfg2.contains("tcp://198.51.100.9:53"));
        assert!(cfg2.contains("\"noiz\": true"));

        // 3. Tor / WebTunnel edit
        let wt = "webtunnel [2001:db8:1::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://b1.example.com/p1 ver=0.0.5";
        let mut sf = vec![String::new(); 30];
        sf[0] = "28".into();
        sf[1] = "snowflake".into();
        sf[2] = "@Tor".into();
        sf[26] = STANDARD.encode(wt);
        let mut p3 = parse_profile_input(&format!("slipnet://{}", STANDARD.encode(sf.join("|"))), "Local", 3).unwrap();
        let mut ed3 = ProfileEditor::from_profile(&p3);
        assert_eq!(ed3.protocol, EditorProtocol::Tor);
        assert!(ed3.tor_bridges.contains("b1.example.com/p1"));
        ed3.tor_bridges = "webtunnel [2001:db8:1::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://b2.example.com/p2 ver=0.0.5".into();
        ed3.apply_to_profile(&mut p3).unwrap();
        assert_eq!(p3.address, "b2.example.com");
        let cfg3 = generate_runtime_config(&p3, &GuiSettings::default()).unwrap();
        assert!(cfg3.contains("b2.example.com/p2"));

        // 4. DNC create + edit + runtime config generation roundtrip
        let mut ed4 = ProfileEditor::new_dnc("DNS");
        ed4.name = "My DNC".into();
        ed4.address = "t1.example.com, t2.example.com".into();
        ed4.public_key = pk.into();
        ed4.resolvers = "8.8.8.8:53, 1.1.1.1:53".into();
        ed4.dnc_direct = "198.51.100.10:53".into();
        ed4.dnc_tcp_resolver = "1.1.1.1:53".into();
        ed4.dnc_carrier = "aaaa".into();
        ed4.dnc_stealth = true;
        ed4.dnc_full_tag = true;
        ed4.dnc_hunt = true;
        ed4.dnc_scan = "198.51.100.0/24".into();
        ed4.dnc_pps = "450".into();
        ed4.dnc_cache = "resolvers.txt".into();
        let (raw4, proto4, addr4, port4) = ed4.build_raw().unwrap();
        assert_eq!(proto4, "DNC");
        assert_eq!(addr4, "t1.example.com");
        assert_eq!(port4, 53);
        let p4 = parse_profile_input(&raw4, "DNS", 4).unwrap();
        assert_eq!(p4.protocol, "DNC");
        assert_eq!(p4.name, "My DNC");
        let ed4_back = ProfileEditor::from_profile(&p4);
        assert_eq!(ed4_back.protocol, EditorProtocol::Dnc);
        assert_eq!(ed4_back.dnc_carrier, "aaaa");
        assert!(ed4_back.dnc_stealth);
        assert!(ed4_back.dnc_full_tag);
        assert!(ed4_back.dnc_hunt);
        assert_eq!(ed4_back.dnc_scan, "198.51.100.0/24");
        assert_eq!(ed4_back.dnc_pps, "450");
        assert_eq!(ed4_back.dnc_cache, "resolvers.txt");
        let cfg4 = generate_runtime_config(&p4, &GuiSettings::default()).unwrap();
        assert!(cfg4.contains("\"type\": \"dnc\""));
        assert!(cfg4.contains("\"direct\": \"198.51.100.10:53\""));
        assert!(cfg4.contains("\"carrier\": \"aaaa\""));
        assert!(cfg4.contains("\"stealth\": true"));
        assert!(cfg4.contains("\"full_tag\": true"));
        assert!(cfg4.contains("\"hunt\": true"));
        assert!(cfg4.contains("\"198.51.100.0/24\""));
        assert!(cfg4.contains("\"cache\": \"resolvers.txt\""));
    }
}

// ============================================================================
// NekoRay / Throne / SlipNet-style Structured Profile Editor
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    WireGuard,
    Hysteria2,
    Dnstt,
    Slipstream,
    Dnc,
    Tor,
    CustomJson,
}

impl EditorProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "Shadowsocks",
            Self::WireGuard => "WireGuard",
            Self::Hysteria2 => "Hysteria2",
            Self::Dnstt => "DNSTT / NoizDNS / VayDNS",
            Self::Slipstream => "Slipstream (QUIC-DNS)",
            Self::Dnc => "DNC (DNS-over-DNS)",
            Self::Tor => "Tor / WebTunnel",
            Self::CustomJson => "Custom JSON",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProfileEditor {
    pub profile_id: u64,
    pub protocol: EditorProtocol,
    pub name: String,
    pub group: String,
    pub address: String,
    pub port: String,
    pub uuid: String,
    pub password: String,
    pub username: String,
    pub flow: String,
    pub method: String,
    pub alter_id: String,
    pub network: String,
    pub host: String,
    pub path: String,
    pub security: String,
    pub sni: String,
    pub alpn: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub allow_insecure: bool,
    pub private_key: String,
    pub pre_shared_key: String,
    pub local_address: String,
    pub reserved: String,
    pub mtu: String,
    pub keepalive: String,
    pub obfs_password: String,
    pub up_mbps: String,
    pub down_mbps: String,
    pub resolvers: String,
    pub doh: String,
    pub dot: String,
    pub client_id_size: String,
    pub noiz: bool,
    pub is_vaydns: bool,
    pub backend: String,
    pub dnc_direct: String,
    pub dnc_tcp_resolver: String,
    pub dnc_carrier: String,
    pub dnc_stealth: bool,
    pub dnc_full_tag: bool,
    pub dnc_hunt: bool,
    pub dnc_scan: String,
    pub dnc_pps: String,
    pub dnc_cache: String,
    pub tor_bridges: String,
    pub raw_fallback: String,
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn percent_encode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':' | b',') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn format_host_authority(host: &str) -> String {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

fn json_str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn json_str_list(v: &Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

impl ProfileEditor {
    /// Create a fresh structured editor pre-configured for adding a brand-new `dnc` config
    /// (`profile_id == 0` indicates creation mode instead of editing an existing profile).
    pub fn new_dnc(group: &str) -> Self {
        Self {
            profile_id: 0,
            protocol: EditorProtocol::Dnc,
            name: String::new(),
            group: if group.trim().is_empty() {
                "Default".into()
            } else {
                group.trim().to_string()
            },
            address: String::new(),
            port: "53".into(),
            uuid: String::new(),
            password: String::new(),
            username: String::new(),
            flow: String::new(),
            method: String::new(),
            alter_id: "0".into(),
            network: "tcp".into(),
            host: String::new(),
            path: String::new(),
            security: "none".into(),
            sni: String::new(),
            alpn: String::new(),
            fingerprint: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            allow_insecure: false,
            private_key: String::new(),
            pre_shared_key: String::new(),
            local_address: "10.0.0.2/32".into(),
            reserved: String::new(),
            mtu: String::new(),
            keepalive: String::new(),
            obfs_password: String::new(),
            up_mbps: String::new(),
            down_mbps: String::new(),
            resolvers: "8.8.8.8:53, 1.1.1.1:53".into(),
            doh: String::new(),
            dot: String::new(),
            client_id_size: "8".into(),
            noiz: false,
            is_vaydns: false,
            backend: "socks".into(),
            dnc_direct: String::new(),
            dnc_tcp_resolver: String::new(),
            dnc_carrier: "txt".into(),
            dnc_stealth: false,
            dnc_full_tag: false,
            dnc_hunt: false,
            dnc_scan: String::new(),
            dnc_pps: "300".into(),
            dnc_cache: String::new(),
            tor_bridges: String::new(),
            raw_fallback: String::new(),
        }
    }

    pub fn from_profile(p: &Profile) -> Self {
        let mut ed = Self {
            profile_id: p.id,
            protocol: EditorProtocol::CustomJson,
            name: p.name.clone(),
            group: p.group.clone(),
            address: p.address.clone(),
            port: if p.port > 0 { p.port.to_string() } else { String::new() },
            uuid: String::new(),
            password: String::new(),
            username: String::new(),
            flow: String::new(),
            method: String::new(),
            alter_id: "0".into(),
            network: "tcp".into(),
            host: String::new(),
            path: String::new(),
            security: "none".into(),
            sni: String::new(),
            alpn: String::new(),
            fingerprint: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            allow_insecure: false,
            private_key: String::new(),
            pre_shared_key: String::new(),
            local_address: "10.0.0.2/32".into(),
            reserved: String::new(),
            mtu: String::new(),
            keepalive: String::new(),
            obfs_password: String::new(),
            up_mbps: String::new(),
            down_mbps: String::new(),
            resolvers: String::new(),
            doh: String::new(),
            dot: String::new(),
            client_id_size: "8".into(),
            noiz: p.protocol.eq_ignore_ascii_case("NoizDNS"),
            is_vaydns: p.protocol.eq_ignore_ascii_case("VayDNS"),
            backend: "socks".into(),
            dnc_direct: String::new(),
            dnc_tcp_resolver: String::new(),
            dnc_carrier: "txt".into(),
            dnc_stealth: false,
            dnc_full_tag: false,
            dnc_hunt: false,
            dnc_scan: String::new(),
            dnc_pps: "300".into(),
            dnc_cache: String::new(),
            tor_bridges: String::new(),
            raw_fallback: p.raw.clone(),
        };

        let raw_trimmed = p.raw.trim();
        let ob_opt: Option<Value> = if raw_trimmed.starts_with('{') {
            serde_json::from_str::<Value>(raw_trimmed)
                .ok()
                .and_then(|root| extract_all_proxy_outbounds(&root).into_iter().next().map(|(_, v)| v))
        } else {
            share_link_to_singbox_outbound(raw_trimmed).ok()
        };

        let Some(ob) = ob_opt else {
            return ed;
        };

        let ty = json_str_field(&ob, "type").to_ascii_lowercase();
        let fill_tls = |ed: &mut Self, ob: &Value| {
            if let Some(tls) = ob.get("tls") {
                if tls.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false) {
                    ed.sni = json_str_field(tls, "server_name");
                    ed.alpn = json_str_list(tls, "alpn").join(",");
                    ed.allow_insecure = tls.get("insecure").and_then(|x| x.as_bool()).unwrap_or(false);
                    if let Some(utls) = tls.get("utls") {
                        ed.fingerprint = json_str_field(utls, "fingerprint");
                    }
                    if let Some(reality) = tls.get("reality") {
                        if reality.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false) {
                            ed.security = "reality".into();
                            ed.public_key = json_str_field(reality, "public_key");
                            ed.short_id = json_str_field(reality, "short_id");
                            return;
                        }
                    }
                    ed.security = "tls".into();
                }
            }
        };
        let fill_transport = |ed: &mut Self, ob: &Value| {
            if let Some(tr) = ob.get("transport") {
                let net = json_str_field(tr, "type").to_ascii_lowercase();
                if !net.is_empty() {
                    ed.network = net.clone();
                }
                match net.as_str() {
                    "ws" | "websocket" => {
                        ed.network = "ws".into();
                        ed.path = json_str_field(tr, "path");
                        if let Some(hdrs) = tr.get("headers") {
                            ed.host = json_str_field(hdrs, "Host");
                        }
                    }
                    "httpupgrade" => {
                        ed.path = json_str_field(tr, "path");
                        ed.host = json_str_field(tr, "host");
                    }
                    "grpc" => {
                        ed.path = json_str_field(tr, "service_name");
                    }
                    _ => {}
                }
            }
        };

        match ty.as_str() {
            "vless" => {
                ed.protocol = EditorProtocol::Vless;
                ed.address = json_str_field(&ob, "server");
                ed.port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443).to_string();
                ed.uuid = json_str_field(&ob, "uuid");
                ed.flow = json_str_field(&ob, "flow");
                fill_tls(&mut ed, &ob);
                fill_transport(&mut ed, &ob);
            }
            "vmess" => {
                ed.protocol = EditorProtocol::Vmess;
                ed.address = json_str_field(&ob, "server");
                ed.port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443).to_string();
                ed.uuid = json_str_field(&ob, "uuid");
                let sec = json_str_field(&ob, "security");
                ed.method = if sec.is_empty() { "auto".into() } else { sec };
                ed.alter_id = ob.get("alter_id").and_then(|x| x.as_u64()).unwrap_or(0).to_string();
                fill_tls(&mut ed, &ob);
                fill_transport(&mut ed, &ob);
            }
            "trojan" => {
                ed.protocol = EditorProtocol::Trojan;
                ed.address = json_str_field(&ob, "server");
                ed.port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443).to_string();
                ed.password = json_str_field(&ob, "password");
                ed.security = "tls".into();
                fill_tls(&mut ed, &ob);
                fill_transport(&mut ed, &ob);
            }
            "shadowsocks" => {
                ed.protocol = EditorProtocol::Shadowsocks;
                ed.address = json_str_field(&ob, "server");
                ed.port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(8388).to_string();
                ed.method = json_str_field(&ob, "method");
                ed.password = json_str_field(&ob, "password");
            }
            "wireguard" => {
                ed.protocol = EditorProtocol::WireGuard;
                let (srv, pt, pubk, psk, res_val) = if let Some(peer) = ob
                    .get("peers")
                    .and_then(|x| x.as_array())
                    .and_then(|a| a.first())
                {
                    (
                        json_str_field(peer, "address"),
                        peer.get("port").and_then(|x| x.as_u64()).unwrap_or(51820),
                        json_str_field(peer, "public_key"),
                        json_str_field(peer, "pre_shared_key"),
                        peer.get("reserved").cloned(),
                    )
                } else {
                    (
                        json_str_field(&ob, "server"),
                        ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(51820),
                        json_str_field(&ob, "peer_public_key"),
                        json_str_field(&ob, "pre_shared_key"),
                        ob.get("reserved").cloned(),
                    )
                };
                ed.address = srv;
                ed.port = pt.to_string();
                ed.private_key = json_str_field(&ob, "private_key");
                ed.public_key = pubk;
                ed.pre_shared_key = psk;
                let addrs = {
                    let a = json_str_list(&ob, "local_address");
                    if a.is_empty() { json_str_list(&ob, "address") } else { a }
                };
                if !addrs.is_empty() {
                    ed.local_address = addrs.join(", ");
                }
                if let Some(rv) = res_val {
                    match rv {
                        Value::String(s) => ed.reserved = s,
                        Value::Array(arr) => {
                            let parts: Vec<String> = arr
                                .iter()
                                .filter_map(|x| x.as_u64().map(|n| n.to_string()))
                                .collect();
                            ed.reserved = parts.join(",");
                        }
                        _ => {}
                    }
                }
                if let Some(m) = ob.get("mtu").and_then(|x| x.as_u64()) {
                    ed.mtu = m.to_string();
                }
                if let Some(ka) = ob.get("keepalive").and_then(|x| x.as_u64()) {
                    ed.keepalive = ka.to_string();
                }
            }
            "hysteria2" => {
                ed.protocol = EditorProtocol::Hysteria2;
                ed.address = json_str_field(&ob, "server");
                ed.port = ob.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443).to_string();
                ed.password = json_str_field(&ob, "password");
                ed.security = "tls".into();
                fill_tls(&mut ed, &ob);
                if let Some(obfs) = ob.get("obfs") {
                    ed.obfs_password = json_str_field(obfs, "password");
                }
                if let Some(u) = ob.get("up_mbps").and_then(|x| x.as_u64()) {
                    if u > 0 { ed.up_mbps = u.to_string(); }
                }
                if let Some(d) = ob.get("down_mbps").and_then(|x| x.as_u64()) {
                    if d > 0 { ed.down_mbps = d.to_string(); }
                }
            }
            "dnstt" | "noizdns" | "vaydns" => {
                ed.protocol = EditorProtocol::Dnstt;
                ed.address = {
                    let d = json_str_field(&ob, "domain");
                    if d.is_empty() { json_str_field(&ob, "server") } else { d }
                };
                ed.port = "53".into();
                ed.public_key = {
                    let k = json_str_field(&ob, "pubkey");
                    if k.is_empty() { json_str_field(&ob, "public_key") } else { k }
                };
                let res = {
                    let r = json_str_list(&ob, "resolvers");
                    if r.is_empty() { json_str_list(&ob, "resolver") } else { r }
                };
                ed.resolvers = res.join(", ");
                ed.doh = json_str_field(&ob, "doh");
                ed.dot = json_str_field(&ob, "dot");
                ed.username = json_str_field(&ob, "username");
                ed.password = json_str_field(&ob, "password");
                let bk = json_str_field(&ob, "backend");
                ed.backend = if bk.is_empty() { "socks".into() } else { bk };
                ed.noiz = ty == "noizdns"
                    || ob.get("noiz").and_then(|x| x.as_bool()).unwrap_or(false)
                    || p.protocol.eq_ignore_ascii_case("NoizDNS");
                ed.is_vaydns = ty == "vaydns" || p.protocol.eq_ignore_ascii_case("VayDNS");
                let cid = ob.get("client_id_size").and_then(|x| x.as_u64()).unwrap_or(8);
                ed.client_id_size = cid.to_string();
                if let Some(m) = ob.get("mtu").and_then(|x| x.as_u64()) {
                    ed.mtu = m.to_string();
                }
            }
            "slipstream" => {
                ed.protocol = EditorProtocol::Slipstream;
                ed.address = {
                    let d = json_str_field(&ob, "domain");
                    if d.is_empty() { json_str_field(&ob, "server") } else { d }
                };
                ed.port = "53".into();
                let res = {
                    let r = json_str_list(&ob, "resolvers");
                    if r.is_empty() { json_str_list(&ob, "resolver") } else { r }
                };
                ed.resolvers = res.join(", ");
                ed.doh = json_str_field(&ob, "doh");
                ed.dot = json_str_field(&ob, "dot");
                ed.sni = {
                    let s = json_str_field(&ob, "sni");
                    if s.is_empty() { json_str_field(&ob, "server_name") } else { s }
                };
                ed.allow_insecure = ob.get("insecure").and_then(|x| x.as_bool()).unwrap_or(true);
                ed.username = json_str_field(&ob, "username");
                ed.password = json_str_field(&ob, "password");
                let bk = json_str_field(&ob, "backend");
                ed.backend = if bk.is_empty() { "socks".into() } else { bk };
            }
            "dnc" => {
                ed.protocol = EditorProtocol::Dnc;
                let mut doms = json_str_list(&ob, "domains");
                if doms.is_empty() {
                    doms = json_str_list(&ob, "domain");
                }
                if doms.is_empty() {
                    doms = json_str_list(&ob, "server");
                }
                ed.address = doms.join(", ");
                ed.port = "53".into();
                ed.public_key = {
                    let k = json_str_field(&ob, "pubkey");
                    if k.is_empty() { json_str_field(&ob, "public_key") } else { k }
                };
                let res = {
                    let r = json_str_list(&ob, "resolvers");
                    if r.is_empty() { json_str_list(&ob, "resolver") } else { r }
                };
                ed.resolvers = res.join(", ");
                ed.dnc_direct = json_str_field(&ob, "direct");
                ed.dnc_tcp_resolver = {
                    let t = json_str_field(&ob, "tcp_resolver");
                    if t.is_empty() { json_str_field(&ob, "tcp-resolver") } else { t }
                };
                ed.pre_shared_key = json_str_field(&ob, "psk");
                let car = json_str_field(&ob, "carrier");
                ed.dnc_carrier = if car.is_empty() { "txt".into() } else { car };
                ed.dnc_stealth = ob.get("stealth").and_then(|x| x.as_bool()).unwrap_or(false);
                ed.dnc_full_tag = ob
                    .get("full_tag")
                    .or_else(|| ob.get("full-tag"))
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let scan_list = json_str_list(&ob, "scan");
                ed.dnc_scan = scan_list.join(", ");
                ed.dnc_hunt = ob.get("hunt").and_then(|x| x.as_bool()).unwrap_or(false)
                    || !scan_list.is_empty();
                let pps_val = ob
                    .get("pps")
                    .and_then(|x| x.as_f64())
                    .filter(|v| v.is_finite() && *v >= 10.0)
                    .unwrap_or(300.0);
                ed.dnc_pps = format!("{pps_val:.0}");
                ed.dnc_cache = json_str_field(&ob, "cache");
            }
            "tor" | "snowflake" => {
                ed.protocol = EditorProtocol::Tor;
                ed.port = "443".into();
                let bridges = {
                    let b = json_str_list(&ob, "bridges");
                    if b.is_empty() { json_str_list(&ob, "bridge") } else { b }
                };
                ed.tor_bridges = bridges.join("\n");
                ed.address = extract_tor_bridge_display_host(&bridges);
            }
            _ => {
                ed.protocol = EditorProtocol::CustomJson;
            }
        }
        ed
    }

    /// Build canonical share link or single-node sing-box JSON from the structured fields.
    /// Returns `(raw, protocol_label, display_address, display_port)`.
    pub fn build_raw(&self) -> Result<(String, String, String, u16)> {
        let name = self.name.trim();
        let frag = if name.is_empty() {
            String::new()
        } else {
            format!("#{}", percent_encode_component(name))
        };

        match self.protocol {
            EditorProtocol::Vless => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let uuid = self.uuid.trim();
                if uuid.is_empty() { bail!("UUID is required"); }
                let mut q: Vec<String> = vec!["encryption=none".into()];
                let net = self.network.trim().to_ascii_lowercase();
                if !net.is_empty() {
                    q.push(format!("type={}", percent_encode_query_val(&net)));
                }
                if !self.flow.trim().is_empty() {
                    q.push(format!("flow={}", percent_encode_query_val(self.flow.trim())));
                }
                let sec = self.security.trim().to_ascii_lowercase();
                q.push(format!("security={}", if sec.is_empty() { "none" } else { sec.as_str() }));
                if !self.sni.trim().is_empty() {
                    q.push(format!("sni={}", percent_encode_query_val(self.sni.trim())));
                }
                if !self.alpn.trim().is_empty() {
                    q.push(format!("alpn={}", percent_encode_query_val(self.alpn.trim())));
                }
                if !self.fingerprint.trim().is_empty() {
                    q.push(format!("fp={}", percent_encode_query_val(self.fingerprint.trim())));
                }
                if sec == "reality" {
                    if !self.public_key.trim().is_empty() {
                        q.push(format!("pbk={}", percent_encode_query_val(self.public_key.trim())));
                    }
                    if !self.short_id.trim().is_empty() {
                        q.push(format!("sid={}", percent_encode_query_val(self.short_id.trim())));
                    }
                }
                if self.allow_insecure {
                    q.push("allowInsecure=1".into());
                }
                if !self.host.trim().is_empty() {
                    q.push(format!("host={}", percent_encode_query_val(self.host.trim())));
                }
                if !self.path.trim().is_empty() {
                    if net == "grpc" {
                        q.push(format!("serviceName={}", percent_encode_query_val(self.path.trim())));
                    } else {
                        q.push(format!("path={}", percent_encode_query_val(self.path.trim())));
                    }
                }
                let raw = format!(
                    "vless://{}@{}:{}?{}{}",
                    percent_encode_component(uuid),
                    format_host_authority(server),
                    port,
                    q.join("&"),
                    frag
                );
                Ok((raw, "VLESS".into(), server.to_string(), port))
            }
            EditorProtocol::Vmess => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let uuid = self.uuid.trim();
                if uuid.is_empty() { bail!("UUID is required"); }
                let aid: u64 = self.alter_id.trim().parse().unwrap_or(0);
                let scy = if self.method.trim().is_empty() { "auto" } else { self.method.trim() };
                let net = if self.network.trim().is_empty() { "tcp" } else { self.network.trim() };
                let tls_str = if self.security.trim().eq_ignore_ascii_case("tls") { "tls" } else { "" };
                let v = json!({
                    "v": "2",
                    "ps": if name.is_empty() { format!("{server}:{port}") } else { name.to_string() },
                    "add": server,
                    "port": port,
                    "id": uuid,
                    "aid": aid,
                    "scy": scy,
                    "net": net,
                    "type": "none",
                    "host": self.host.trim(),
                    "path": self.path.trim(),
                    "tls": tls_str,
                    "sni": self.sni.trim(),
                    "alpn": self.alpn.trim(),
                });
                let raw = format!("vmess://{}", STANDARD.encode(serde_json::to_string(&v)?));
                Ok((raw, "VMess".into(), server.to_string(), port))
            }
            EditorProtocol::Trojan => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let pw = self.password.trim();
                if pw.is_empty() { bail!("Password is required"); }
                let mut q: Vec<String> = Vec::new();
                let net = self.network.trim().to_ascii_lowercase();
                if !net.is_empty() && net != "tcp" {
                    q.push(format!("type={}", percent_encode_query_val(&net)));
                }
                let sec = self.security.trim().to_ascii_lowercase();
                if !sec.is_empty() {
                    q.push(format!("security={}", percent_encode_query_val(&sec)));
                }
                if !self.sni.trim().is_empty() {
                    q.push(format!("sni={}", percent_encode_query_val(self.sni.trim())));
                }
                if !self.alpn.trim().is_empty() {
                    q.push(format!("alpn={}", percent_encode_query_val(self.alpn.trim())));
                }
                if !self.fingerprint.trim().is_empty() {
                    q.push(format!("fp={}", percent_encode_query_val(self.fingerprint.trim())));
                }
                if sec == "reality" {
                    if !self.public_key.trim().is_empty() {
                        q.push(format!("pbk={}", percent_encode_query_val(self.public_key.trim())));
                    }
                    if !self.short_id.trim().is_empty() {
                        q.push(format!("sid={}", percent_encode_query_val(self.short_id.trim())));
                    }
                }
                if self.allow_insecure {
                    q.push("allowInsecure=1".into());
                }
                if !self.host.trim().is_empty() {
                    q.push(format!("host={}", percent_encode_query_val(self.host.trim())));
                }
                if !self.path.trim().is_empty() {
                    if net == "grpc" {
                        q.push(format!("serviceName={}", percent_encode_query_val(self.path.trim())));
                    } else {
                        q.push(format!("path={}", percent_encode_query_val(self.path.trim())));
                    }
                }
                let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
                let raw = format!(
                    "trojan://{}@{}:{}{}{}",
                    percent_encode_component(pw),
                    format_host_authority(server),
                    port,
                    qs,
                    frag
                );
                Ok((raw, "Trojan".into(), server.to_string(), port))
            }
            EditorProtocol::Shadowsocks => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let method = self.method.trim();
                if method.is_empty() { bail!("Cipher method is required"); }
                let pw = self.password.trim();
                if pw.is_empty() { bail!("Password / PSK is required"); }
                let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{pw}"));
                let raw = format!("ss://{}@{}:{}{}", userinfo, format_host_authority(server), port, frag);
                Ok((raw, "SS".into(), server.to_string(), port))
            }
            EditorProtocol::WireGuard => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let privk = self.private_key.trim();
                if privk.is_empty() { bail!("Private Key is required"); }
                let pubk = self.public_key.trim();
                if pubk.is_empty() { bail!("Peer Public Key is required"); }
                let mut q = vec![format!("publickey={}", percent_encode_component(pubk))];
                if !self.local_address.trim().is_empty() {
                    let clean_addrs: Vec<&str> = self
                        .local_address
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !clean_addrs.is_empty() {
                        q.push(format!("address={}", percent_encode_query_val(&clean_addrs.join(","))));
                    }
                }
                if !self.pre_shared_key.trim().is_empty() {
                    q.push(format!("presharedkey={}", percent_encode_component(self.pre_shared_key.trim())));
                }
                if !self.reserved.trim().is_empty() {
                    q.push(format!("reserved={}", percent_encode_query_val(self.reserved.trim())));
                }
                if !self.mtu.trim().is_empty() {
                    q.push(format!("mtu={}", percent_encode_query_val(self.mtu.trim())));
                }
                if !self.keepalive.trim().is_empty() {
                    q.push(format!("keepalive={}", percent_encode_query_val(self.keepalive.trim())));
                }
                let raw = format!(
                    "wg://{}@{}:{}?{}{}",
                    percent_encode_component(privk),
                    format_host_authority(server),
                    port,
                    q.join("&"),
                    frag
                );
                Ok((raw, "WireGuard".into(), server.to_string(), port))
            }
            EditorProtocol::Hysteria2 => {
                let server = self.address.trim();
                if server.is_empty() { bail!("Server address is required"); }
                let port: u16 = self.port.trim().parse().context("Invalid port (1..65535)")?;
                let pw = self.password.trim();
                if pw.is_empty() { bail!("Password is required"); }
                let mut q: Vec<String> = Vec::new();
                if !self.sni.trim().is_empty() {
                    q.push(format!("sni={}", percent_encode_query_val(self.sni.trim())));
                }
                if self.allow_insecure {
                    q.push("insecure=1".into());
                }
                if !self.obfs_password.trim().is_empty() {
                    q.push("obfs=salamander".into());
                    q.push(format!("obfs-password={}", percent_encode_component(self.obfs_password.trim())));
                }
                let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
                let raw = format!(
                    "hy2://{}@{}:{}{}{}",
                    percent_encode_component(pw),
                    format_host_authority(server),
                    port,
                    qs,
                    frag
                );
                Ok((raw, "Hysteria2".into(), server.to_string(), port))
            }
            EditorProtocol::Dnstt => {
                let domain = self.address.trim().trim_matches('.');
                if domain.is_empty() { bail!("Tunnel domain is required"); }
                let pk = self.public_key.trim();
                if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("Public Key must be 64 hex characters (32 bytes)");
                }
                let mut q = vec![format!("pubkey={pk}")];
                let res_clean: Vec<&str> = self
                    .resolvers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !res_clean.is_empty() {
                    q.push(format!("resolver={}", percent_encode_query_val(&res_clean.join(","))));
                }
                if !self.doh.trim().is_empty() {
                    q.push(format!("doh={}", percent_encode_component(self.doh.trim())));
                }
                if !self.dot.trim().is_empty() {
                    q.push(format!("dot={}", percent_encode_query_val(self.dot.trim())));
                }
                if !self.username.trim().is_empty() {
                    q.push(format!("user={}", percent_encode_component(self.username.trim())));
                }
                if !self.password.trim().is_empty() {
                    q.push(format!("password={}", percent_encode_component(self.password.trim())));
                }
                if self.noiz {
                    q.push("noiz=1".into());
                }
                if let Ok(cid) = self.client_id_size.trim().parse::<usize>() {
                    if cid != 8 && cid > 0 {
                        q.push(format!("clientid-size={cid}"));
                    }
                }
                if let Ok(m) = self.mtu.trim().parse::<usize>() {
                    if m >= 48 {
                        q.push(format!("mtu={m}"));
                    }
                }
                let bk = self.backend.trim().to_ascii_lowercase();
                if !bk.is_empty() && bk != "socks" {
                    q.push(format!("backend={}", percent_encode_query_val(&bk)));
                }
                let proto_label = if self.is_vaydns {
                    "VayDNS"
                } else if self.noiz {
                    "NoizDNS"
                } else {
                    "DNSTT"
                };
                let raw = format!("dnstt://{domain}?{}{}", q.join("&"), frag);
                Ok((raw, proto_label.into(), domain.to_string(), 53))
            }
            EditorProtocol::Slipstream => {
                let domain = self.address.trim().trim_matches('.');
                if domain.is_empty() { bail!("Tunnel domain is required"); }
                let mut q: Vec<String> = Vec::new();
                let res_clean: Vec<&str> = self
                    .resolvers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !res_clean.is_empty() {
                    q.push(format!("resolver={}", percent_encode_query_val(&res_clean.join(","))));
                }
                if !self.doh.trim().is_empty() {
                    q.push(format!("doh={}", percent_encode_component(self.doh.trim())));
                }
                if !self.dot.trim().is_empty() {
                    q.push(format!("dot={}", percent_encode_query_val(self.dot.trim())));
                }
                if !self.sni.trim().is_empty() {
                    q.push(format!("sni={}", percent_encode_query_val(self.sni.trim())));
                }
                q.push(format!("insecure={}", if self.allow_insecure { "1" } else { "0" }));
                if !self.username.trim().is_empty() {
                    q.push(format!("user={}", percent_encode_component(self.username.trim())));
                }
                if !self.password.trim().is_empty() {
                    q.push(format!("password={}", percent_encode_component(self.password.trim())));
                }
                let bk = self.backend.trim().to_ascii_lowercase();
                if !bk.is_empty() && bk != "socks" {
                    q.push(format!("backend={}", percent_encode_query_val(&bk)));
                }
                let raw = format!("slipstream://{domain}?{}{}", q.join("&"), frag);
                Ok((raw, "Slipstream".into(), domain.to_string(), 53))
            }
            EditorProtocol::Dnc => {
                let domains: Vec<String> = self
                    .address
                    .split(',')
                    .map(|d| d.trim().trim_matches('.').to_string())
                    .filter(|d| !d.is_empty())
                    .collect();
                if domains.is_empty() {
                    bail!("At least one delegated domain is required (e.g. t.example.com)");
                }
                let pk = self.public_key.trim();
                if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("Server Public Key must be 64 hex characters (32 bytes)");
                }
                let psk = self.pre_shared_key.trim();
                if !psk.is_empty() && (psk.len() != 64 || !psk.bytes().all(|b| b.is_ascii_hexdigit())) {
                    bail!("PSK must be 64 hex characters (32 bytes) or left empty");
                }
                let mut q: Vec<String> = Vec::new();
                let res_clean: Vec<&str> = self
                    .resolvers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !res_clean.is_empty() {
                    q.push(format!("resolver={}", percent_encode_query_val(&res_clean.join(","))));
                }
                if !self.dnc_direct.trim().is_empty() {
                    q.push(format!("direct={}", percent_encode_query_val(self.dnc_direct.trim())));
                }
                if !self.dnc_tcp_resolver.trim().is_empty() {
                    q.push(format!(
                        "tcp_resolver={}",
                        percent_encode_query_val(self.dnc_tcp_resolver.trim())
                    ));
                }
                let car = self.dnc_carrier.trim().to_ascii_lowercase();
                if !car.is_empty() && car != "txt" {
                    q.push(format!("carrier={}", percent_encode_query_val(&car)));
                }
                if !psk.is_empty() {
                    q.push(format!("psk={psk}"));
                }
                if self.dnc_stealth {
                    q.push("stealth=1".into());
                }
                if self.dnc_full_tag {
                    q.push("full_tag=1".into());
                }
                let scan_clean: Vec<&str> = self
                    .dnc_scan
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if self.dnc_hunt || !scan_clean.is_empty() {
                    q.push("hunt=1".into());
                }
                if !scan_clean.is_empty() {
                    q.push(format!("scan={}", percent_encode_query_val(&scan_clean.join(","))));
                }
                if let Ok(pps_v) = self.dnc_pps.trim().parse::<f64>() {
                    if pps_v.is_finite() && pps_v >= 10.0 && (pps_v - 300.0).abs() > f64::EPSILON {
                        q.push(format!("pps={pps_v:.0}"));
                    }
                }
                if !self.dnc_cache.trim().is_empty() {
                    q.push(format!("cache={}", percent_encode_component(self.dnc_cache.trim())));
                }
                let qs = if q.is_empty() {
                    String::new()
                } else {
                    format!("?{}", q.join("&"))
                };
                let raw = format!("dnc://{}@{}{}{}", pk, domains.join(","), qs, frag);
                Ok((raw, "DNC".into(), domains[0].clone(), 53))
            }
            EditorProtocol::Tor => {
                let bridges: Vec<String> = self
                    .tor_bridges
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from)
                    .collect();
                let display_host = extract_tor_bridge_display_host(&bridges);
                let mut ob = Map::new();
                ob.insert("type".into(), json!("tor"));
                ob.insert("tag".into(), json!("proxy"));
                if !bridges.is_empty() {
                    ob.insert("bridges".into(), json!(bridges));
                }
                let cfg = json!({
                    "outbounds": [Value::Object(ob), { "type": "direct", "tag": "direct" }],
                    "route": { "final": "proxy" }
                });
                let raw = serde_json::to_string_pretty(&cfg)?;
                Ok((raw, "Tor".into(), display_host, 443))
            }
            EditorProtocol::CustomJson => {
                let parsed = parse_profile_input(&self.raw_fallback, &self.group, self.profile_id)?;
                Ok((parsed.raw, parsed.protocol, parsed.address, parsed.port))
            }
        }
    }

    pub fn to_singbox_json_pretty(&self) -> Result<String> {
        let (raw, _, _, _) = self.build_raw()?;
        if raw.trim_start().starts_with('{') {
            return Ok(raw);
        }
        let ob = share_link_to_singbox_outbound(&raw)?;
        let cfg = json!({
            "outbounds": [ob, { "type": "direct", "tag": "direct" }],
            "route": { "final": "proxy" }
        });
        Ok(serde_json::to_string_pretty(&cfg)?)
    }

    pub fn apply_to_profile(&self, profile: &mut Profile) -> Result<()> {
        let (raw, proto, addr, port) = self.build_raw()?;
        let new_name = self.name.trim();
        profile.name = if new_name.is_empty() {
            format!("{addr}:{port}")
        } else {
            new_name.to_string()
        };
        let new_group = self.group.trim();
        if !new_group.is_empty() {
            profile.group = new_group.to_string();
        }
        profile.protocol = proto;
        profile.address = addr;
        profile.port = port;
        profile.raw = raw;
        Ok(())
    }
}

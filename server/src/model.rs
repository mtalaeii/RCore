//! Core configuration, user, inbound, outbound, routing, and panel data models
//! for `rcore-server`.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    #[default]
    None,
    Tls,
    Reality,
}

impl Security {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    Ws,
    HttpUpgrade,
    Grpc,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::HttpUpgrade => "httpupgrade",
            Self::Grpc => "grpc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpPolicy {
    #[default]
    Reject,
    KickOldest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResetStrategy {
    #[default]
    NoReset,
    Day,
    Week,
    Month,
    Year,
}

impl ResetStrategy {
    pub fn interval_secs(self) -> Option<u64> {
        match self {
            Self::NoReset => None,
            Self::Day => Some(86_400),
            Self::Week => Some(7 * 86_400),
            Self::Month => Some(30 * 86_400),
            Self::Year => Some(365 * 86_400),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRecord {
    pub id: String,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    #[serde(default)]
    pub is_sudo: bool,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserTemplate {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub expire_days: u64,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub ip_policy: IpPolicy,
    #[serde(default)]
    pub speed_limit_kbps: u64,
    #[serde(default)]
    pub reset_strategy: ResetStrategy,
    #[serde(default)]
    pub allowed_inbounds: Vec<String>,
    #[serde(default)]
    pub username_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteNode {
    pub id: String,
    pub name: String,
    pub address: String,
    pub api_port: u16,
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub usage_coefficient: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubSettings {
    #[serde(default)]
    pub profile_title: String,
    #[serde(default)]
    pub support_url: String,
    #[serde(default)]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub announce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealitySettings {
    #[serde(default = "default_reality_dest")]
    pub dest: String,
    #[serde(default = "default_reality_snis")]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(default = "default_max_time_diff")]
    pub max_time_diff_ms: u64,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default = "default_spider_x")]
    pub spider_x: String,
}

fn default_fingerprint() -> String {
    "chrome".to_string()
}

fn default_spider_x() -> String {
    "/".to_string()
}

fn default_reality_dest() -> String {
    "www.microsoft.com:443".to_string()
}

fn default_reality_snis() -> Vec<String> {
    vec!["www.microsoft.com".to_string()]
}

fn default_max_time_diff() -> u64 {
    0
}

impl Default for RealitySettings {
    fn default() -> Self {
        Self {
            dest: default_reality_dest(),
            server_names: default_reality_snis(),
            private_key: String::new(),
            public_key: String::new(),
            short_ids: Vec::new(),
            max_time_diff_ms: default_max_time_diff(),
            fingerprint: default_fingerprint(),
            spider_x: default_spider_x(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsSettings {
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fallback_dest: String,
}

fn default_listen() -> String {
    "0.0.0.0".to_string()
}

fn default_true() -> bool {
    true
}

fn default_ss_method() -> String {
    "2022-blake3-aes-128-gcm".to_string()
}

fn default_hy2_mbps() -> u64 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub id: String,
    pub tag: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub protocol: Protocol,
    #[serde(default = "default_listen")]
    pub listen: String,
    pub port: u16,
    #[serde(default)]
    pub security: Security,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub reality: RealitySettings,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub grpc_service_name: String,
    #[serde(default = "default_ss_method")]
    pub ss_method: String,
    #[serde(default)]
    pub ss_server_key: String,
    #[serde(default)]
    pub hy2_obfs_password: String,
    #[serde(default)]
    pub hy2_masquerade: String,
    #[serde(default = "default_hy2_mbps")]
    pub hy2_up_mbps: u64,
    #[serde(default = "default_hy2_mbps")]
    pub hy2_down_mbps: u64,
    #[serde(default = "default_true")]
    pub sniffing: bool,
    /// Per-config IP limit per user (0 = inherit user's max_ips; >0 = enforce stricter cap on this config).
    #[serde(default)]
    pub max_ips_per_user: u32,
    /// Per-config behind-NAT/HWID device limit per user (0 = inherit user's max_devices).
    #[serde(default)]
    pub max_devices_per_user: u32,
    /// Hard cap on total simultaneous distinct IPs across the entire config/inbound (0 = unlimited).
    #[serde(default)]
    pub max_total_ips: u32,
    /// Policy when config-level IP/device limit is hit (defaults to strict Reject).
    #[serde(default)]
    pub ip_policy: IpPolicy,
    /// Per-config speed limit in KB/s (1024 B/s, 0 = unlimited). Applied on top of user speed limit.
    #[serde(default)]
    pub speed_limit_kbps: u64,
    /// Inbound-level total traffic cap in bytes (3x-ui style Total Flow GB; 0 = unlimited).
    #[serde(default)]
    pub total_quota_bytes: u64,
    /// Persisted inbound upload bytes.
    #[serde(default)]
    pub up_bytes: u64,
    /// Persisted inbound download bytes.
    #[serde(default)]
    pub down_bytes: u64,
    /// Inbound-level expiration Unix timestamp in seconds (0 = never).
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub remark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredDevice {
    pub hwid: String,
    pub device_uuid: String,
    #[serde(default)]
    pub device_os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub device_model: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub last_ip: String,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
}

fn default_direct_tag() -> String {
    "direct".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub uuid: String,
    pub password: String,
    pub sub_token: String,
    /// Total allowed bytes (up + down). 0 = unlimited.
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    /// Unix timestamp in seconds. 0 = never expires.
    #[serde(default)]
    pub expires_at: u64,
    /// Max concurrent distinct public IPs. 0 = unlimited.
    #[serde(default)]
    pub max_ips: u32,
    /// Max concurrent distinct devices (HWID / NAT TSval / persistent tunnels). 0 = unlimited.
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub ip_policy: IpPolicy,
    /// Per-user bandwidth limit in KB/s (kilobytes per second, or 0 = unlimited).
    #[serde(default)]
    pub speed_limit_kbps: u64,
    /// Per-user egress outbound tag (`direct`, `block`, or custom SOCKS5 outbound).
    #[serde(default = "default_direct_tag")]
    pub outbound_tag: String,
    /// Empty = allowed on all enabled inbounds. Otherwise list of inbound tags.
    #[serde(default)]
    pub allowed_inbounds: Vec<String>,
    #[serde(default)]
    pub devices: Vec<RegisteredDevice>,
    #[serde(default)]
    pub reset_strategy: ResetStrategy,
    #[serde(default)]
    pub last_reset_at: u64,
    /// If true, `on_hold_duration_secs` begins counting down on first connection.
    #[serde(default)]
    pub on_hold: bool,
    #[serde(default)]
    pub on_hold_duration_secs: u64,
    /// Admin username who owns this user (for multi-admin RBAC).
    #[serde(default)]
    pub admin_owner: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub created_at: u64,
}

impl UserRecord {
    pub fn is_inbound_allowed(&self, inbound_tag: &str) -> bool {
        self.allowed_inbounds.is_empty()
            || self.allowed_inbounds.iter().any(|t| t == inbound_tag)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        !self.on_hold && self.expires_at > 0 && now >= self.expires_at
    }

    pub fn is_over_quota(&self, extra_up: u64, extra_down: u64) -> bool {
        if self.quota_bytes == 0 {
            return false;
        }
        self.up_bytes
            .saturating_add(self.down_bytes)
            .saturating_add(extra_up)
            .saturating_add(extra_down)
            >= self.quota_bytes
    }

    pub fn status(&self, now: u64, extra_up: u64, extra_down: u64) -> &'static str {
        if !self.enabled {
            "disabled"
        } else if self.on_hold {
            "on_hold"
        } else if self.is_expired(now) {
            "expired"
        } else if self.is_over_quota(extra_up, extra_down) {
            "limited"
        } else {
            "active"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: String,
    /// `"direct"`, `"block"`, or `"socks5"`
    pub kind: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default = "default_true")]
    pub block_private_ip: bool,
    #[serde(default = "default_true")]
    pub block_bittorrent: bool,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub blocked_cidrs: Vec<String>,
    #[serde(default)]
    pub direct_domains: Vec<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            block_private_ip: true,
            block_bittorrent: true,
            blocked_domains: Vec::new(),
            blocked_cidrs: Vec::new(),
            direct_domains: Vec::new(),
        }
    }
}

fn default_panel_bind() -> String {
    "0.0.0.0".to_string()
}

fn default_panel_port() -> u16 {
    2053
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelConfig {
    #[serde(default = "default_panel_bind")]
    pub bind: String,
    #[serde(default = "default_panel_port")]
    pub port: u16,
    #[serde(default)]
    pub base_path: String,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    pub jwt_secret: String,
    #[serde(default)]
    pub public_host: String,
    #[serde(default)]
    pub sub_base_url: String,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
}

fn default_tsval_window() -> u64 {
    180
}

fn default_ip_ttl() -> u64 {
    90
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    #[serde(default = "default_true")]
    pub enable_syn_fingerprint: bool,
    #[serde(default = "default_tsval_window")]
    pub tsval_window_secs: u64,
    #[serde(default = "default_ip_ttl")]
    pub ip_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub enforce_nat_devices: bool,
    /// Maximum allowed client clock skew in seconds for VMess / REALITY / SS-2022.
    /// `0` (default, matching modern 3x-ui) disables clock rejection and relies on
    /// cryptographic AuthID / Salt / SessionId replay caches instead.
    #[serde(default)]
    pub max_clock_skew_secs: u64,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for GlobalSettings {
    fn default() -> Self {
        Self {
            enable_syn_fingerprint: true,
            tsval_window_secs: default_tsval_window(),
            ip_ttl_secs: default_ip_ttl(),
            enforce_nat_devices: true,
            max_clock_skew_secs: 0,
            log_level: default_log_level(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerState {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    pub panel: PanelConfig,
    #[serde(default)]
    pub settings: GlobalSettings,
    #[serde(default)]
    pub sub_settings: SubSettings,
    #[serde(default)]
    pub admins: Vec<AdminRecord>,
    #[serde(default)]
    pub templates: Vec<UserTemplate>,
    #[serde(default)]
    pub nodes: Vec<RemoteNode>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub users: Vec<UserRecord>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
}

fn default_schema_version() -> u32 {
    1
}

//! 100% Pure-Rust GeoShield privacy suite built natively into `rcore` core:
//! - Automatic exit GeoIP detection (or 59 manual city presets across 600 CLDR timezones & 249 countries)
//! - Native OS timezone, region, and locale sync (with RAII + crash-recovery restoration)
//! - Browser WebRTC lockdown & Zero-ECS DNS-over-HTTPS managed policies (Chrome/Edge/Brave/Vivaldi/Opera/Firefox)
//! - Core Router-level WebRTC STUN port block (`3478, 3479, 5349, 19302-19309`), IPv6 leak block (`2000::/3`),
//!   and fail-closed VPN Kill Switch (blocks all non-LAN / non-proxy-server traffic on proxy outage)
//! - Pure-Rust Local Browser Companion HTTP Bridge (`127.0.0.1:47821`)
//! - Built-in RFC 5389 UDP STUN & Exit GeoIP Leak Audit (`rcore geoshield check`)

pub mod bridge;
pub mod geo_data;
pub mod geoip;
pub mod os_shield;
pub mod presets;
pub mod stun;
pub mod timezone;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::outbound::Outbound;
use crate::{log_debug, log_info, log_warn};

use bridge::{BridgeProfilePayload, LocalBridgeServer};
use geoip::{fetch_exit_geoip, probe_proxy_alive, GeoLocationInfo};
use os_shield::GeoShieldGuard;
use presets::{find_preset, get_country_metadata, iana_to_windows_timezone, location_presets};

pub const DEFAULT_BRIDGE_PORT: u16 = 47821;

/// Configuration for `rcore`'s built-in pure-Rust GeoShield privacy engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoShieldConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Optional city preset ID (e.g. `"de-fra"`, `"us-nyc"`, `"ch-zrh"`).
    /// When `None`, automatically syncs to the active proxy exit IP's GeoIP location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default = "default_true")]
    pub sync_timezone: bool,
    #[serde(default = "default_true")]
    pub sync_locale: bool,
    #[serde(default = "default_true")]
    pub spoof_location: bool,
    #[serde(default = "default_true")]
    pub webrtc_protection: bool,
    #[serde(default = "default_true")]
    pub webrtc_strict: bool,
    #[serde(default = "default_true")]
    pub dns_doh_protection: bool,
    #[serde(default = "default_true")]
    pub block_ipv6_leak: bool,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    #[serde(default = "default_true")]
    pub bridge_enabled: bool,
    #[serde(default = "default_bridge_port")]
    pub bridge_port: u16,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_secs: u64,
}

fn default_true() -> bool {
    true
}
fn default_bridge_port() -> u16 {
    DEFAULT_BRIDGE_PORT
}
fn default_poll_secs() -> u64 {
    60
}

impl Default for GeoShieldConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: None,
            sync_timezone: true,
            sync_locale: true,
            spoof_location: true,
            webrtc_protection: true,
            webrtc_strict: true,
            dns_doh_protection: true,
            block_ipv6_leak: true,
            kill_switch: true,
            bridge_enabled: true,
            bridge_port: DEFAULT_BRIDGE_PORT,
            poll_interval_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveLocationTarget {
    pub source: String, // "vpn-auto" | "manual-preset"
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub latitude: f64,
    pub longitude: f64,
    pub iana_timezone: String,
    pub windows_timezone: String,
    pub locale: String,
    pub windows_geo_id: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc_offset: Option<String>,
}

impl ActiveLocationTarget {
    pub fn from_geoip(geo: &GeoLocationInfo) -> Self {
        let meta = get_country_metadata(&geo.country_code);
        let win_tz = geo
            .windows_timezone
            .clone()
            .or_else(|| iana_to_windows_timezone(&geo.iana_timezone).map(String::from))
            .unwrap_or_else(|| "UTC".into());
        Self {
            source: "vpn-auto".into(),
            country: geo.country.clone(),
            country_code: geo.country_code.clone(),
            city: geo.city.clone(),
            latitude: geo.latitude,
            longitude: geo.longitude,
            iana_timezone: geo.iana_timezone.clone(),
            windows_timezone: win_tz,
            locale: meta.locale.to_string(),
            windows_geo_id: meta.windows_geo_id,
            utc_offset: if geo.utc_offset.is_empty() {
                None
            } else {
                Some(geo.utc_offset.clone())
            },
        }
    }

    pub fn from_preset(p: &presets::LocationPreset) -> Self {
        Self {
            source: "manual-preset".into(),
            country: p.country.clone(),
            country_code: p.country_code.clone(),
            city: p.city.clone(),
            latitude: p.latitude,
            longitude: p.longitude,
            iana_timezone: p.iana_timezone.clone(),
            windows_timezone: p.windows_timezone.clone(),
            locale: p.locale.clone(),
            windows_geo_id: p.windows_geo_id,
            utc_offset: None,
        }
    }
}

/// Lock-free atomic network policy shared with `Router` so every routed connection
/// enforces GeoShield's WebRTC STUN block, IPv6 leak block, and Kill Switch at zero cost.
#[derive(Debug, Default)]
pub struct GeoShieldPolicy {
    pub block_webrtc_stun: AtomicBool,
    pub block_ipv6_leak: AtomicBool,
    pub kill_switch_engaged: AtomicBool,
}

impl GeoShieldPolicy {
    pub fn from_config(cfg: &GeoShieldConfig) -> Self {
        Self {
            block_webrtc_stun: AtomicBool::new(cfg.enabled && cfg.webrtc_protection),
            block_ipv6_leak: AtomicBool::new(cfg.enabled && cfg.block_ipv6_leak),
            kill_switch_engaged: AtomicBool::new(false),
        }
    }

    pub fn should_block_stun(&self, port: u16) -> bool {
        self.block_webrtc_stun.load(Ordering::Relaxed) && stun::is_stun_port(port)
    }

    pub fn should_block_ipv6(&self, ip: Option<IpAddr>) -> bool {
        if !self.block_ipv6_leak.load(Ordering::Relaxed) {
            return false;
        }
        match ip {
            Some(IpAddr::V6(v6)) => (v6.segments()[0] & 0xe000) == 0x2000, // global unicast 2000::/3
            _ => false,
        }
    }

    pub fn is_kill_switch_engaged(&self) -> bool {
        self.kill_switch_engaged.load(Ordering::Acquire)
    }
}

/// Pure-Rust UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) with zero external chrono crate.
pub fn utc_iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if mo <= 2 { 1 } else { 0 };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn build_bridge_payload(
    cfg: &GeoShieldConfig,
    target: Option<&ActiveLocationTarget>,
) -> BridgeProfilePayload {
    BridgeProfilePayload {
        active: cfg.enabled && target.is_some(),
        location_spoofing_enabled: cfg.spoof_location,
        timezone_spoofing_enabled: cfg.sync_timezone,
        locale_sync_enabled: cfg.sync_locale,
        webrtc_protection_enabled: cfg.webrtc_protection,
        webrtc_strict_mode: cfg.webrtc_strict,
        latitude: target.map(|t| t.latitude),
        longitude: target.map(|t| t.longitude),
        accuracy_meters: 25,
        iana_timezone: target.map(|t| t.iana_timezone.clone()),
        country: target.map(|t| t.country.clone()),
        country_code: target.map(|t| t.country_code.clone()),
        city: target.map(|t| t.city.clone()),
        locale: target.map(|t| t.locale.clone()),
        updated_at: utc_iso_now(),
    }
}

/// Live GeoShield background runtime managed by `inbound::run_core`.
pub struct GeoShieldRuntime {
    guard: Arc<Mutex<Option<GeoShieldGuard>>>,
    bridge: Arc<tokio::sync::Mutex<LocalBridgeServer>>,
    task: Option<JoinHandle<()>>,
}

impl GeoShieldRuntime {
    pub async fn start(
        cfg: GeoShieldConfig,
        proxy_outbound: Option<Arc<dyn Outbound>>,
        policy: Arc<GeoShieldPolicy>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Self {
        let manual_target = cfg
            .preset
            .as_deref()
            .and_then(find_preset)
            .map(|p| ActiveLocationTarget::from_preset(&p));

        if let Some(ref raw_p) = cfg.preset {
            if !raw_p.trim().is_empty() && manual_target.is_none() {
                log_warn!(
                    "geoshield",
                    "unknown preset '{raw_p}' — falling back to automatic exit GeoIP sync (run `rcore geoshield presets` to list IDs)"
                );
            }
        }

        let mut bridge_srv = LocalBridgeServer::new(build_bridge_payload(&cfg, manual_target.as_ref()));
        if cfg.bridge_enabled && cfg.bridge_port > 0 {
            if bridge_srv.start(cfg.bridge_port).await {
                log_info!(
                    "geoshield/bridge",
                    "browser companion bridge listening on {}",
                    bridge_srv.url()
                );
            } else {
                log_warn!(
                    "geoshield/bridge",
                    "could not bind browser companion bridge on 127.0.0.1:{}",
                    cfg.bridge_port
                );
            }
        }

        let guard_slot: Arc<Mutex<Option<GeoShieldGuard>>> = Arc::new(Mutex::new(None));
        let bridge_arc = Arc::new(tokio::sync::Mutex::new(bridge_srv));

        // If user selected an explicit manual preset, apply it immediately before polling.
        if let Some(ref target) = manual_target {
            log_info!(
                "geoshield",
                "applying manual preset: {}, {} (TZ={}, locale={})",
                target.city,
                target.country_code,
                target.iana_timezone,
                target.locale
            );
            let g = GeoShieldGuard::apply(&cfg, target);
            if let Ok(mut slot) = guard_slot.lock() {
                *slot = Some(g);
            }
        }

        let guard_bg = guard_slot.clone();
        let bridge_bg = bridge_arc.clone();
        let policy_bg = policy.clone();
        let cfg_bg = cfg.clone();

        let task = tokio::spawn(async move {
            let mut last_exit_ip: Option<String> = None;
            let mut consecutive_failures: u32 = 0;
            let poll_secs = cfg_bg.poll_interval_secs.clamp(15, 600);

            // Give TUN routes and inbounds a moment to finish coming up before first probe
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }

            loop {
                match fetch_exit_geoip(proxy_outbound.clone()).await {
                    Some(geo) => {
                        if consecutive_failures > 0 && policy_bg.is_kill_switch_engaged() {
                            policy_bg.kill_switch_engaged.store(false, Ordering::Release);
                            log_info!(
                                "geoshield/killswitch",
                                "proxy tunnel recovered (exit {} — {}, {}) — Kill Switch disengaged",
                                geo.ip,
                                geo.city,
                                geo.country_code
                            );
                        }
                        consecutive_failures = 0;

                        // Only block global IPv6 when exit is IPv4-only (if dual-stack VPN has exit IPv6, allow it).
                        let should_block_v6 = cfg_bg.block_ipv6_leak && geo.ipv6.is_none();
                        policy_bg
                            .block_ipv6_leak
                            .store(should_block_v6, Ordering::Release);

                        let ip_changed = last_exit_ip.as_deref() != Some(geo.ip.as_str());
                        if ip_changed {
                            last_exit_ip = Some(geo.ip.clone());
                            log_info!(
                                "geoshield/geoip",
                                "exit {} ({}, {} — TZ: {}, ISP: {}, via {})",
                                geo.ip,
                                geo.city,
                                geo.country_code,
                                geo.iana_timezone,
                                geo.isp,
                                geo.provider
                            );

                            if manual_target.is_none() {
                                let target = ActiveLocationTarget::from_geoip(&geo);
                                if let Ok(mut slot) = guard_bg.lock() {
                                    if let Some(ref mut existing) = *slot {
                                        existing.update_target(&cfg_bg, &target);
                                    } else {
                                        *slot = Some(GeoShieldGuard::apply(&cfg_bg, &target));
                                    }
                                }
                                let payload = build_bridge_payload(&cfg_bg, Some(&target));
                                bridge_bg.lock().await.update_payload(payload).await;
                            }
                        }
                    }
                    None => {
                        // Verify true proxy liveness before counting toward Kill Switch so
                        // third-party GeoIP API rate-limits (HTTP 429) never drop a healthy VPN!
                        if probe_proxy_alive(proxy_outbound.clone()).await {
                            if policy_bg.is_kill_switch_engaged() {
                                policy_bg.kill_switch_engaged.store(false, Ordering::Release);
                                log_info!(
                                    "geoshield/killswitch",
                                    "proxy connectivity recovered — Kill Switch disengaged"
                                );
                            }
                            consecutive_failures = 0;
                            log_debug!(
                                "geoshield/geoip",
                                "GeoIP providers rate-limited/slow, but proxy tunnel is healthy (keeping connection active)"
                            );
                        } else {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            log_debug!(
                                "geoshield/geoip",
                                "proxy connectivity check failed (attempt #{consecutive_failures}/3)"
                            );
                            if cfg_bg.kill_switch
                                && consecutive_failures >= 3
                                && !policy_bg.is_kill_switch_engaged()
                            {
                                policy_bg.kill_switch_engaged.store(true, Ordering::Release);
                                log_warn!(
                                    "geoshield/killswitch",
                                    "proxy tunnel unreachable ({consecutive_failures} consecutive checks failed) — Kill Switch ENGAGED (blocking non-LAN traffic until tunnel recovers)"
                                );
                            }
                        }
                    }
                }

                let sleep_dur = if consecutive_failures > 0 {
                    Duration::from_secs(6)
                } else {
                    Duration::from_secs(poll_secs)
                };

                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            guard: guard_slot,
            bridge: bridge_arc,
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(h) = self.task.take() {
            h.abort();
            let _ = h.await;
        }
        self.bridge.lock().await.stop();
        if let Ok(mut slot) = self.guard.lock() {
            if let Some(mut g) = slot.take() {
                g.restore_now();
            }
        }
    }
}

impl Drop for GeoShieldRuntime {
    fn drop(&mut self) {
        if let Some(h) = self.task.take() {
            h.abort();
        }
        if let Ok(mut slot) = self.guard.lock() {
            if let Some(mut g) = slot.take() {
                g.restore_now();
            }
        }
    }
}

/// CLI helper: `rcore geoshield presets`
pub fn print_presets() {
    let presets = location_presets();
    println!(
        "{:<8} {:<34} {:<30} {:<8}",
        "ID", "LOCATION", "IANA TIMEZONE", "LOCALE"
    );
    println!("{}", "-".repeat(84));
    for p in &presets {
        println!(
            "{:<8} {:<34} {:<30} {:<8}",
            p.id, p.label, p.iana_timezone, p.locale
        );
    }
    println!("\nTotal: {} presets (use with `rcore run -c ... --geoshield --geoshield-preset <ID>`)", presets.len());
}

/// CLI helper: `rcore geoshield check [-c ...]` — runs a full leak & privacy audit.
pub async fn run_leak_check(outbound: Option<Arc<dyn Outbound>>) {
    println!("== rcore GeoShield Privacy & Leak Audit ==");
    let via = if outbound.is_some() {
        "proxy outbound"
    } else {
        "direct host network"
    };
    println!("  Probe path     : {via}");

    let (geo_res, stun_res) = tokio::join!(
        fetch_exit_geoip(outbound),
        stun::probe_stun_servers(2500)
    );
    let sys_tz = timezone::get_current_timezone();
    let (webrtc_pol, doh_pol) = os_shield::check_browser_policy_status();

    match &geo_res {
        Some(g) => {
            println!("  Exit IPv4      : {} ({}, {})", g.ip, g.city, g.country);
            println!(
                "  Exit IPv6      : {}",
                g.ipv6.as_deref().unwrap_or("none (IPv4-only)")
            );
            println!("  Exit ISP / ASN : {} {}", g.isp, g.asn);
            println!("  Exit Timezone  : {} (UTC{})", g.iana_timezone, g.utc_offset);
            let tz_match = timezone::are_equivalent_timezones(&sys_tz, &g.iana_timezone);
            println!(
                "  System TZ      : {} [{}]",
                sys_tz,
                if tz_match { "MATCHED" } else { "MISMATCH — run with --geoshield" }
            );
        }
        None => {
            println!("  Exit GeoIP     : FAILED (unable to reach GeoIP providers)");
            println!("  System TZ      : {sys_tz}");
        }
    }

    match (&stun_res.reflexive_ip, &geo_res) {
        (Some(stun_ip), Some(g)) => {
            let status = if stun_ip == &g.ip {
                "MATCHES EXIT IP (SAFE)"
            } else {
                "POTENTIAL WEBRTC/STUN LEAK (differs from exit IP!)"
            };
            println!(
                "  UDP STUN Probe : {}:{} via {} ({} ms) [{}]",
                stun_ip,
                stun_res.reflexive_port.unwrap_or(0),
                stun_res.server,
                stun_res.latency_ms,
                status
            );
        }
        (Some(stun_ip), None) => {
            println!(
                "  UDP STUN Probe : {}:{} via {} ({} ms)",
                stun_ip,
                stun_res.reflexive_port.unwrap_or(0),
                stun_res.server,
                stun_res.latency_ms
            );
        }
        (None, _) => {
            println!(
                "  UDP STUN Probe : BLOCKED / UNREACHABLE ({}) [PROTECTED]",
                stun_res.error.as_deref().unwrap_or("timeout")
            );
        }
    }

    println!(
        "  WebRTC Policy  : {}",
        if webrtc_pol {
            "ACTIVE (browser managed policy present)"
        } else {
            "NOT APPLIED"
        }
    );
    println!(
        "  Zero-ECS DoH   : {}",
        if doh_pol {
            "ACTIVE (Cloudflare 1.1.1.1/1.0.0.1 automatic DoH)"
        } else {
            "NOT APPLIED"
        }
    );
}

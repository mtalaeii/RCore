//! 100% Pure-Rust OS & Browser Privacy Shield with RAII cleanup and crash recovery.
//!
//! Zero external binaries (`netsh`, `powershell`, `ipconfig`, `nft`, `resolvectl` are NEVER called):
//! - **Windows**: Pure Win32 Registry API (`RegCreateKeyExW`/`RegQueryValueExW`/`RegSetValueExW`/
//!   `RegDeleteValueW`) + `dnsapi.dll::DnsFlushResolverCache` + `WM_SETTINGCHANGE`.
//! - **Linux**: Pure `std::fs` managed Chromium/Firefox browser policy JSONs + `/etc/localtime`
//!   timezone sync + crash-recovery snapshot under `/run`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{log_debug, log_info, log_warn};

use super::timezone;
use super::{utc_iso_now, ActiveLocationTarget, GeoShieldConfig};

pub const ECS_FREE_DOH_MODE: &str = "automatic";
pub const ECS_FREE_DOH_TEMPLATES: &str =
    "https://1.1.1.1/dns-query{?dns} https://1.0.0.1/dns-query{?dns}";
pub const FIREFOX_TRR_MODE: u32 = 2; // TRR-first with graceful VPN DNS fallback (never hard-bricks)
pub const FIREFOX_DOH_URI: &str = "https://mozilla.cloudflare-dns.com/dns-query";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryBackupEntry {
    pub key_path: String,
    pub value_name: String,
    pub existed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>, // "REG_SZ" | "REG_DWORD"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_data: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStateSnapshot {
    pub captured_at: String,
    pub original_timezone: Option<String>,
    pub original_geo_id: Option<i32>,
    pub original_locale: Option<String>,
    #[serde(default)]
    pub registry_backups: Vec<RegistryBackupEntry>,
    #[serde(default)]
    pub written_policy_files: Vec<String>,
}

impl SystemStateSnapshot {
    #[allow(dead_code)]
    pub fn add_registry_backup_once(&mut self, entry: RegistryBackupEntry) {
        let exists = self.registry_backups.iter().any(|b| {
            b.key_path.eq_ignore_ascii_case(&entry.key_path)
                && b.value_name.eq_ignore_ascii_case(&entry.value_name)
        });
        if !exists {
            self.registry_backups.push(entry);
        }
    }

    #[allow(dead_code)]
    pub fn add_policy_file_once(&mut self, path: &str) {
        if !self.written_policy_files.iter().any(|p| p == path) {
            self.written_policy_files.push(path.to_string());
        }
    }
}

pub fn snapshot_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("rcore")
                .join("geoshield-snapshot.json");
        }
        std::env::temp_dir().join("rcore-geoshield-snapshot.json")
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/run/rcore-geoshield-snapshot.json")
        } else if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            PathBuf::from(xdg).join("rcore-geoshield-snapshot.json")
        } else {
            std::env::temp_dir().join("rcore-geoshield-snapshot.json")
        }
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/var/tmp/rcore-geoshield-snapshot.json")
        } else if let Some(home) = std::env::var_os("HOME") {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("rcore")
                .join("geoshield-snapshot.json")
        } else {
            std::env::temp_dir().join("rcore-geoshield-snapshot.json")
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        std::env::temp_dir().join("rcore-geoshield-snapshot.json")
    }
}

fn save_snapshot(snap: &SystemStateSnapshot) {
    let path = snapshot_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(snap) {
        let _ = std::fs::write(&path, json);
    }
}

fn load_snapshot() -> Option<SystemStateSnapshot> {
    let text = std::fs::read_to_string(snapshot_file_path()).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn has_active_snapshot() -> bool {
    snapshot_file_path().is_file()
}

fn remove_snapshot_file() {
    let _ = std::fs::remove_file(snapshot_file_path());
}

/// Recover any leftover GeoShield OS changes from an unclean previous exit / SIGKILL.
pub fn recover_stale_geoshield() -> bool {
    let Some(snap) = load_snapshot() else {
        return false;
    };
    log_warn!(
        "geoshield",
        "found stale GeoShield snapshot from {} — restoring original OS settings",
        snap.captured_at
    );
    restore_snapshot(&snap);
    remove_snapshot_file();
    true
}

/// Inspect current browser WebRTC & Zero-ECS DoH policy status (used by `rcore geoshield check`).
pub fn check_browser_policy_status() -> (bool, bool) {
    platform::check_browser_policy_status()
}

pub fn restore_snapshot(snap: &SystemStateSnapshot) {
    platform::restore_all(snap);
}

/// RAII guard that applies OS-level GeoShield protections and guarantees clean restoration on Drop.
pub struct GeoShieldGuard {
    snapshot: SystemStateSnapshot,
    restored: bool,
}

impl GeoShieldGuard {
    pub fn apply(cfg: &GeoShieldConfig, target: &ActiveLocationTarget) -> Self {
        let mut snap = load_snapshot().unwrap_or_else(|| SystemStateSnapshot {
            captured_at: utc_iso_now(),
            ..Default::default()
        });
        if snap.captured_at.is_empty() {
            snap.captured_at = utc_iso_now();
        }

        // 1. Timezone sync
        if cfg.sync_timezone {
            let current_tz = timezone::get_current_timezone();
            if snap.original_timezone.is_none() && current_tz != "Unknown" {
                snap.original_timezone = Some(current_tz.clone());
            }
            if !timezone::are_equivalent_timezones(&current_tz, &target.iana_timezone) {
                match timezone::set_system_timezone(
                    &target.iana_timezone,
                    &target.windows_timezone,
                    target.utc_offset.as_deref(),
                ) {
                    Ok(applied) => log_info!(
                        "geoshield/tz",
                        "timezone synced: '{}' -> '{}'",
                        current_tz,
                        applied
                    ),
                    Err(e) => log_warn!(
                        "geoshield/tz",
                        "could not change OS timezone (run elevated for full OS timezone sync): {e}"
                    ),
                }
            } else {
                log_debug!("geoshield/tz", "timezone already aligned ({current_tz})");
            }
        }

        // 2. OS-specific region/locale, location lockdown, browser WebRTC & Zero-ECS DoH policies
        platform::apply_all(cfg, target, &mut snap);
        save_snapshot(&snap);

        Self {
            snapshot: snap,
            restored: false,
        }
    }

    /// Re-apply location/timezone/region when the exit IP changes during a live session.
    pub fn update_target(&mut self, cfg: &GeoShieldConfig, target: &ActiveLocationTarget) {
        if cfg.sync_timezone {
            let current_tz = timezone::get_current_timezone();
            if !timezone::are_equivalent_timezones(&current_tz, &target.iana_timezone) {
                match timezone::set_system_timezone(
                    &target.iana_timezone,
                    &target.windows_timezone,
                    target.utc_offset.as_deref(),
                ) {
                    Ok(applied) => log_info!(
                        "geoshield/tz",
                        "timezone re-synced: '{}' -> '{}'",
                        current_tz,
                        applied
                    ),
                    Err(e) => log_debug!("geoshield/tz", "timezone re-sync skipped: {e}"),
                }
            }
        }
        platform::apply_all(cfg, target, &mut self.snapshot);
        save_snapshot(&self.snapshot);
    }

    pub fn restore_now(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        platform::restore_all(&self.snapshot);
        remove_snapshot_file();
        log_info!("geoshield", "original OS timezone, locale & browser policies restored");
    }
}

impl Drop for GeoShieldGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{FreeLibrary, NO_ERROR};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
        KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    const GEO_NATION_KEY: &str = "HKCU\\Control Panel\\International\\Geo";
    const INTL_KEY: &str = "HKCU\\Control Panel\\International";
    const LOCATION_CONSENT_HKLM: &str =
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";
    const LOCATION_CONSENT_HKCU: &str =
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";
    const LOCATION_CONSENT_NONPACKAGED_HKLM: &str =
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\\NonPackaged";
    const LOCATION_CONSENT_NONPACKAGED_HKCU: &str =
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\\NonPackaged";
    const DEVICE_ACCESS_LOCATION_HKCU: &str =
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\DeviceAccess\\Global\\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}";
    const LOCATION_SENSORS_POLICY_HKLM: &str =
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors";
    const GEOSHIELD_LOCATION_HKCU: &str = "HKCU\\Software\\GeoShield\\ActiveLocation";
    const CHROMIUM_POLICY_KEYS: &[&str] = &[
        "HKLM\\SOFTWARE\\Policies\\Google\\Chrome",
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge",
        "HKLM\\SOFTWARE\\Policies\\BraveSoftware\\Brave",
        "HKLM\\SOFTWARE\\Policies\\Vivaldi",
        "HKLM\\SOFTWARE\\Policies\\Opera Software",
    ];
    const FIREFOX_PREF_KEY: &str = "HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Preferences";
    const DNS_CLIENT_POLICY_KEY: &str =
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn split_hive(key_path: &str) -> Option<(HKEY, &str)> {
        if let Some(sub) = key_path
            .strip_prefix("HKCU\\")
            .or_else(|| key_path.strip_prefix("HKEY_CURRENT_USER\\"))
        {
            Some((HKEY_CURRENT_USER, sub))
        } else if let Some(sub) = key_path
            .strip_prefix("HKLM\\")
            .or_else(|| key_path.strip_prefix("HKEY_LOCAL_MACHINE\\"))
        {
            Some((HKEY_LOCAL_MACHINE, sub))
        } else {
            None
        }
    }

    fn query_reg(key_path: &str, value_name: &str) -> RegistryBackupEntry {
        let mut entry = RegistryBackupEntry {
            key_path: key_path.to_string(),
            value_name: value_name.to_string(),
            existed: false,
            value_type: None,
            value_data: None,
        };
        let Some((hive, sub)) = split_hive(key_path) else {
            return entry;
        };
        let sub_w = to_wide_null(sub);
        let name_w = to_wide_null(value_name);

        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != NO_ERROR {
                return entry;
            }
            let mut vtype: u32 = 0;
            let mut size: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null(),
                &mut vtype,
                null_mut(),
                &mut size,
            );
            if rc == NO_ERROR && size > 0 {
                let mut buf = vec![0u8; size as usize];
                if RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    null(),
                    &mut vtype,
                    buf.as_mut_ptr(),
                    &mut size,
                ) == NO_ERROR
                {
                    entry.existed = true;
                    if vtype == REG_DWORD && buf.len() >= 4 {
                        let v = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                        entry.value_type = Some("REG_DWORD".into());
                        entry.value_data = Some(v.to_string());
                    } else if vtype == REG_SZ {
                        let u16s: Vec<u16> = buf
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let nul = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
                        entry.value_type = Some("REG_SZ".into());
                        entry.value_data = Some(String::from_utf16_lossy(&u16s[..nul]));
                    }
                }
            }
            RegCloseKey(hkey);
        }
        entry
    }

    fn set_reg_sz(key_path: &str, value_name: &str, val: &str) -> bool {
        let Some((hive, sub)) = split_hive(key_path) else {
            return false;
        };
        let sub_w = to_wide_null(sub);
        let name_w = to_wide_null(value_name);
        let data_w = to_wide_null(val);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegCreateKeyExW(
                hive,
                sub_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hkey,
                null_mut(),
            );
            if rc != NO_ERROR {
                return false;
            }
            let ok = RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                (data_w.len() * 2) as u32,
            ) == NO_ERROR;
            RegCloseKey(hkey);
            ok
        }
    }

    fn set_reg_dword(key_path: &str, value_name: &str, val: u32) -> bool {
        let Some((hive, sub)) = split_hive(key_path) else {
            return false;
        };
        let sub_w = to_wide_null(sub);
        let name_w = to_wide_null(value_name);
        let bytes = val.to_le_bytes();
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegCreateKeyExW(
                hive,
                sub_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hkey,
                null_mut(),
            );
            if rc != NO_ERROR {
                return false;
            }
            let ok = RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                4,
            ) == NO_ERROR;
            RegCloseKey(hkey);
            ok
        }
    }

    fn delete_reg_value(key_path: &str, value_name: &str) {
        let Some((hive, sub)) = split_hive(key_path) else {
            return;
        };
        let sub_w = to_wide_null(sub);
        let name_w = to_wide_null(value_name);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == NO_ERROR {
                let _ = RegDeleteValueW(hkey, name_w.as_ptr());
                RegCloseKey(hkey);
            }
        }
    }

    fn set_reg_sz_if_changed(key: &str, name: &str, val: &str) -> bool {
        let cur = query_reg(key, name);
        if cur.existed && cur.value_data.as_deref() == Some(val) {
            return true;
        }
        set_reg_sz(key, name, val)
    }

    fn set_reg_dword_if_changed(key: &str, name: &str, val: u32) -> bool {
        let cur = query_reg(key, name);
        let exp = val.to_string();
        if cur.existed && cur.value_data.as_deref() == Some(exp.as_str()) {
            return true;
        }
        set_reg_dword(key, name, val)
    }

    fn restore_reg_entry(entry: &RegistryBackupEntry) {
        if !entry.existed {
            delete_reg_value(&entry.key_path, &entry.value_name);
            return;
        }
        match (entry.value_type.as_deref(), entry.value_data.as_deref()) {
            (Some("REG_DWORD"), Some(d)) => {
                if let Ok(v) = d.parse::<u32>() {
                    set_reg_dword(&entry.key_path, &entry.value_name, v);
                }
            }
            (Some("REG_SZ"), Some(s)) => {
                set_reg_sz(&entry.key_path, &entry.value_name, s);
            }
            _ => {}
        }
    }

    fn flush_windows_dns_cache() {
        unsafe {
            let dll = LoadLibraryA(b"dnsapi.dll\0".as_ptr());
            if dll.is_null() {
                return;
            }
            if let Some(proc_fn) = GetProcAddress(dll, b"DnsFlushResolverCache\0".as_ptr()) {
                let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc_fn);
                let _ = f();
            }
            FreeLibrary(dll);
        }
    }

    pub fn check_browser_policy_status() -> (bool, bool) {
        let webrtc_ok = CHROMIUM_POLICY_KEYS
            .iter()
            .any(|k| query_reg(k, "WebRtcIPHandling").existed);
        let doh_ok = CHROMIUM_POLICY_KEYS.iter().any(|k| {
            let mode = query_reg(k, "DnsOverHttpsMode");
            let tpl = query_reg(k, "DnsOverHttpsTemplates");
            mode.existed
                && matches!(mode.value_data.as_deref(), Some("automatic" | "secure"))
                && tpl
                    .value_data
                    .as_deref()
                    .map(|s| s.contains("1.1.1.1") || s.contains("cloudflare-dns.com"))
                    .unwrap_or(false)
        });
        (webrtc_ok, doh_ok)
    }

    pub fn apply_all(
        cfg: &GeoShieldConfig,
        target: &ActiveLocationTarget,
        snap: &mut SystemStateSnapshot,
    ) {
        // 1. Region & Locale (HKCU — works even without Admin!)
        if snap.original_geo_id.is_none() {
            snap.original_geo_id = query_reg(GEO_NATION_KEY, "Nation")
                .value_data
                .and_then(|s| s.trim().parse::<i32>().ok());
        }
        if snap.original_locale.is_none() {
            snap.original_locale = query_reg(INTL_KEY, "LocaleName")
                .value_data
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        snap.add_registry_backup_once(query_reg(GEO_NATION_KEY, "Name"));
        if target.windows_geo_id > 0 {
            set_reg_sz_if_changed(GEO_NATION_KEY, "Nation", &target.windows_geo_id.to_string());
            set_reg_sz_if_changed(GEO_NATION_KEY, "Name", &target.country_code.to_ascii_uppercase());
        }
        if cfg.sync_locale
            && target.locale.contains('-')
            && target
                .locale
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            set_reg_sz_if_changed(INTL_KEY, "LocaleName", &target.locale);
        }
        timezone::broadcast_intl_change();

        // 2. Location sensor & consent lockdown
        if cfg.spoof_location {
            for (k, v) in [
                (LOCATION_CONSENT_HKCU, "Value"),
                (LOCATION_CONSENT_NONPACKAGED_HKCU, "Value"),
                (DEVICE_ACCESS_LOCATION_HKCU, "Value"),
                (LOCATION_CONSENT_HKLM, "Value"),
                (LOCATION_CONSENT_NONPACKAGED_HKLM, "Value"),
            ] {
                snap.add_registry_backup_once(query_reg(k, v));
                let _ = set_reg_sz_if_changed(k, v, "Deny");
            }
            for policy in [
                "DisableLocation",
                "DisableWindowsLocationProvider",
                "DisableLocationScripting",
            ] {
                snap.add_registry_backup_once(query_reg(LOCATION_SENSORS_POLICY_HKLM, policy));
                let _ = set_reg_dword_if_changed(LOCATION_SENSORS_POLICY_HKLM, policy, 1);
            }
            snap.add_registry_backup_once(query_reg(
                FIREFOX_PREF_KEY,
                "geo.provider.ms-windows-location",
            ));
            let _ = set_reg_dword_if_changed(
                FIREFOX_PREF_KEY,
                "geo.provider.ms-windows-location",
                0,
            );

            // Publish active metadata for diagnostics / companion tools
            let _ = set_reg_sz_if_changed(GEOSHIELD_LOCATION_HKCU, "City", &target.city);
            let _ = set_reg_sz_if_changed(GEOSHIELD_LOCATION_HKCU, "Country", &target.country);
            let _ = set_reg_sz_if_changed(
                GEOSHIELD_LOCATION_HKCU,
                "CountryCode",
                &target.country_code,
            );
            let _ = set_reg_sz_if_changed(
                GEOSHIELD_LOCATION_HKCU,
                "Latitude",
                &target.latitude.to_string(),
            );
            let _ = set_reg_sz_if_changed(
                GEOSHIELD_LOCATION_HKCU,
                "Longitude",
                &target.longitude.to_string(),
            );
            let _ = set_reg_sz_if_changed(
                GEOSHIELD_LOCATION_HKCU,
                "Timezone",
                &target.iana_timezone,
            );
            let _ = set_reg_sz_if_changed(GEOSHIELD_LOCATION_HKCU, "Locale", &target.locale);
        }

        // 3. Browser WebRTC managed policies (requires Admin for HKLM; skipped gracefully if non-Admin)
        if cfg.webrtc_protection {
            let policy_val = if cfg.webrtc_strict {
                "disable_non_proxied_udp"
            } else {
                "default_public_interface_only"
            };
            let mut applied_any = false;
            for key in CHROMIUM_POLICY_KEYS {
                snap.add_registry_backup_once(query_reg(key, "WebRtcIPHandling"));
                if set_reg_sz_if_changed(key, "WebRtcIPHandling", policy_val) {
                    applied_any = true;
                }
            }
            let mut ff_prefs = vec![
                "media.peerconnection.ice.default_address_only",
                "media.peerconnection.ice.no_host",
            ];
            if cfg.webrtc_strict {
                ff_prefs.push("media.peerconnection.ice.proxy_only_if_behind_proxy");
            }
            for pref in ff_prefs {
                snap.add_registry_backup_once(query_reg(FIREFOX_PREF_KEY, pref));
                let _ = set_reg_dword_if_changed(FIREFOX_PREF_KEY, pref, 1);
            }
            if applied_any {
                log_debug!("geoshield/win", "browser WebRTC policy applied ({policy_val})");
            }
        }

        // 4. Zero-ECS DNS-over-HTTPS browser policies + DisableSmartNameResolution (SMHNR)
        // Note: Do NOT set Windows DNSClient EnableAutoDoh=2 globally, as it breaks DNS
        // resolution against local TUN DNS hijack adapters (172.19.0.1:53).
        if cfg.dns_doh_protection {
            snap.add_registry_backup_once(query_reg(
                DNS_CLIENT_POLICY_KEY,
                "DisableSmartNameResolution",
            ));
            let _ = set_reg_dword_if_changed(
                DNS_CLIENT_POLICY_KEY,
                "DisableSmartNameResolution",
                1,
            );

            for key in CHROMIUM_POLICY_KEYS {
                snap.add_registry_backup_once(query_reg(key, "BuiltInDnsClientEnabled"));
                snap.add_registry_backup_once(query_reg(key, "DnsOverHttpsMode"));
                snap.add_registry_backup_once(query_reg(key, "DnsOverHttpsTemplates"));
                let _ = set_reg_dword_if_changed(key, "BuiltInDnsClientEnabled", 1);
                let _ = set_reg_sz_if_changed(key, "DnsOverHttpsMode", ECS_FREE_DOH_MODE);
                let _ = set_reg_sz_if_changed(key, "DnsOverHttpsTemplates", ECS_FREE_DOH_TEMPLATES);
            }
            snap.add_registry_backup_once(query_reg(FIREFOX_PREF_KEY, "network.trr.mode"));
            snap.add_registry_backup_once(query_reg(FIREFOX_PREF_KEY, "network.trr.uri"));
            snap.add_registry_backup_once(query_reg(FIREFOX_PREF_KEY, "network.trr.bootstrapAddr"));
            let _ = set_reg_dword_if_changed(FIREFOX_PREF_KEY, "network.trr.mode", FIREFOX_TRR_MODE);
            let _ = set_reg_sz_if_changed(FIREFOX_PREF_KEY, "network.trr.uri", FIREFOX_DOH_URI);
            let _ = set_reg_sz_if_changed(FIREFOX_PREF_KEY, "network.trr.bootstrapAddr", "1.1.1.1");
            flush_windows_dns_cache();
        }
    }

    pub fn restore_all(snap: &SystemStateSnapshot) {
        if let Some(geo_id) = snap.original_geo_id {
            set_reg_sz(GEO_NATION_KEY, "Nation", &geo_id.to_string());
        }
        if let Some(ref loc) = snap.original_locale {
            set_reg_sz(INTL_KEY, "LocaleName", loc);
        }
        for entry in &snap.registry_backups {
            restore_reg_entry(entry);
        }
        if let Some(ref orig_tz) = snap.original_timezone {
            timezone::restore_system_timezone(orig_tz);
        }
        timezone::broadcast_intl_change();
        flush_windows_dns_cache();
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::path::Path;

    const CHROMIUM_POLICY_FILES: &[&str] = &[
        "/etc/opt/chrome/policies/managed/rcore-geoshield.json",
        "/etc/chromium/policies/managed/rcore-geoshield.json",
        "/etc/opt/edge/policies/managed/rcore-geoshield.json",
        "/etc/brave/policies/managed/rcore-geoshield.json",
        "/etc/vivaldi/policies/managed/rcore-geoshield.json",
    ];
    const FIREFOX_POLICY_FILE: &str = "/etc/firefox/policies/policies.json";
    const FIREFOX_MARKER: &str = "rcore_GeoShield_Managed_Policy";

    fn write_if_changed(path: &Path, content: &str) -> bool {
        if let Ok(existing) = std::fs::read_to_string(path) {
            if existing == content {
                return true;
            }
        }
        std::fs::write(path, content).is_ok()
    }

    fn active_location_file() -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("GeoShield")
            .join("active-location.json")
    }

    pub fn check_browser_policy_status() -> (bool, bool) {
        let mut webrtc_ok = false;
        let mut doh_ok = false;
        for p in CHROMIUM_POLICY_FILES {
            if let Ok(txt) = std::fs::read_to_string(p) {
                if txt.contains("WebRtcIPHandling") {
                    webrtc_ok = true;
                }
                if txt.contains("DnsOverHttpsMode") {
                    doh_ok = true;
                }
            }
        }
        if let Ok(txt) = std::fs::read_to_string(FIREFOX_POLICY_FILE) {
            if txt.contains("media.peerconnection.ice.no_host") {
                webrtc_ok = true;
            }
            if txt.contains("network.trr.mode") {
                doh_ok = true;
            }
        }
        (webrtc_ok, doh_ok)
    }

    pub fn apply_all(
        cfg: &GeoShieldConfig,
        target: &ActiveLocationTarget,
        snap: &mut SystemStateSnapshot,
    ) {
        // 1. Write user-level location metadata
        if cfg.spoof_location {
            let path = active_location_file();
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(target) {
                let _ = std::fs::write(&path, json);
            }
        }

        // 2. Managed Chromium browser policies (WebRTC + Zero-ECS DoH)
        if cfg.webrtc_protection || cfg.dns_doh_protection {
            let mut obj = serde_json::Map::new();
            if cfg.webrtc_protection {
                let policy_val = if cfg.webrtc_strict {
                    "disable_non_proxied_udp"
                } else {
                    "default_public_interface_only"
                };
                obj.insert("WebRtcIPHandling".into(), serde_json::json!(policy_val));
            }
            if cfg.dns_doh_protection {
                obj.insert("BuiltInDnsClientEnabled".into(), serde_json::json!(true));
                obj.insert(
                    "DnsOverHttpsMode".into(),
                    serde_json::json!(ECS_FREE_DOH_MODE),
                );
                obj.insert(
                    "DnsOverHttpsTemplates".into(),
                    serde_json::json!(ECS_FREE_DOH_TEMPLATES),
                );
            }
            if let Ok(text) = serde_json::to_string_pretty(&serde_json::Value::Object(obj)) {
                let mut wrote_any = false;
                for path_str in CHROMIUM_POLICY_FILES {
                    let p = Path::new(path_str);
                    if let Some(parent) = p.parent() {
                        let always = path_str.contains("/chrome/")
                            || path_str.contains("/chromium/")
                            || path_str.contains("/brave/");
                        if always || parent.exists() {
                            if std::fs::create_dir_all(parent).is_ok()
                                && write_if_changed(p, &text)
                            {
                                snap.add_policy_file_once(path_str);
                                wrote_any = true;
                            }
                        }
                    }
                }
                if wrote_any {
                    log_debug!("geoshield/linux", "Chromium managed policies updated");
                }
            }

            // 3. Firefox managed policy (never clobber non-GeoShield admin policies)
            let ff_path = Path::new(FIREFOX_POLICY_FILE);
            let can_write_ff = !ff_path.exists()
                || std::fs::read_to_string(ff_path)
                    .map(|c| c.contains(FIREFOX_MARKER) || c.contains("GeoShield_Managed_Policy"))
                    .unwrap_or(false);
            if can_write_ff {
                let mut prefs = serde_json::Map::new();
                if cfg.webrtc_protection {
                    prefs.insert(
                        "media.peerconnection.ice.default_address_only".into(),
                        serde_json::json!({ "Value": true, "Status": "locked" }),
                    );
                    prefs.insert(
                        "media.peerconnection.ice.no_host".into(),
                        serde_json::json!({ "Value": true, "Status": "locked" }),
                    );
                    prefs.insert(
                        "media.peerconnection.ice.proxy_only_if_behind_proxy".into(),
                        serde_json::json!({ "Value": cfg.webrtc_strict, "Status": "locked" }),
                    );
                }
                if cfg.dns_doh_protection {
                    prefs.insert(
                        "network.trr.mode".into(),
                        serde_json::json!({ "Value": FIREFOX_TRR_MODE, "Status": "locked" }),
                    );
                    prefs.insert(
                        "network.trr.uri".into(),
                        serde_json::json!({ "Value": FIREFOX_DOH_URI, "Status": "locked" }),
                    );
                    prefs.insert(
                        "network.trr.bootstrapAddr".into(),
                        serde_json::json!({ "Value": "1.1.1.1", "Status": "locked" }),
                    );
                }
                let ff_json = serde_json::json!({
                    "policies": {
                        "_comment": FIREFOX_MARKER,
                        "Preferences": prefs
                    }
                });
                if let Some(parent) = ff_path.parent() {
                    if std::fs::create_dir_all(parent).is_ok() {
                        if let Ok(text) = serde_json::to_string_pretty(&ff_json) {
                            if write_if_changed(ff_path, &text) {
                                snap.add_policy_file_once(FIREFOX_POLICY_FILE);
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn restore_all(snap: &SystemStateSnapshot) {
        for p in &snap.written_policy_files {
            if p == FIREFOX_POLICY_FILE {
                if let Ok(c) = std::fs::read_to_string(p) {
                    if c.contains(FIREFOX_MARKER) || c.contains("GeoShield_Managed_Policy") {
                        let _ = std::fs::remove_file(p);
                    }
                }
            } else {
                let _ = std::fs::remove_file(p);
            }
        }
        let _ = std::fs::remove_file(active_location_file());
        if let Some(ref orig_tz) = snap.original_timezone {
            timezone::restore_system_timezone(orig_tz);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::*;

    pub fn check_browser_policy_status() -> (bool, bool) {
        (false, false)
    }

    pub fn apply_all(
        _cfg: &GeoShieldConfig,
        _target: &ActiveLocationTarget,
        _snap: &mut SystemStateSnapshot,
    ) {
    }

    pub fn restore_all(_snap: &SystemStateSnapshot) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn doh_policy_stays_safe_automatic_with_ip_literals() {
        assert_eq!(ECS_FREE_DOH_MODE, "automatic");
        assert_eq!(FIREFOX_TRR_MODE, 2);
        for tpl in ECS_FREE_DOH_TEMPLATES.split_whitespace() {
            assert!(tpl.starts_with("https://") && tpl.ends_with("/dns-query{?dns}"));
            let host = tpl
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("");
            assert!(host.parse::<Ipv4Addr>().is_ok());
        }
    }
}

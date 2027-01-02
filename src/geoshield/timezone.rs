//! 100% Pure-Rust Native OS Timezone Engine (zero external helpers:
//! no `tzutil.exe`, `powershell.exe`, `timedatectl`, or `systemsetup`).
//!
//! - **Windows**: Uses Win32 `GetDynamicTimeZoneInformation`, `EnumDynamicTimeZoneInformation`,
//!   `HKLM\...\Time Zones`, `SeTimeZonePrivilege` (`AdjustTokenPrivileges`),
//!   `SetDynamicTimeZoneInformation` / `SetTimeZoneInformation`, and `WM_SETTINGCHANGE("intl")`.
//!   Enforces strict geographic region isolation so fallbacks never cross-contaminate continents.
//! - **Linux**: Reads & atomically updates `/etc/localtime` symlink -> `/usr/share/zoneinfo/<iana>`
//!   plus `/etc/timezone` using direct filesystem syscalls.

#[cfg(any(not(windows), test))]
use super::geo_data::WINDOWS_TZ_STD_OFFSETS;
use super::presets::{iana_to_windows_timezone, windows_tz_std_offset};

#[derive(Clone)]
struct InstalledTz {
    key_name: String,
    /// Standard UTC offset in minutes (east positive: UTC+01:00 = +60, UTC-05:00 = -300).
    std_offset_minutes: i32,
    observes_dst: bool,
    #[cfg(windows)]
    raw: Option<windows_sys::Win32::System::Time::DYNAMIC_TIME_ZONE_INFORMATION>,
}

#[cfg(windows)]
fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_string()
}

#[cfg(windows)]
fn copy_str_to_wide128(s: &str) -> [u16; 128] {
    let mut out = [0u16; 128];
    for (i, ch) in s.encode_utf16().take(127).enumerate() {
        out[i] = ch;
    }
    out
}

/// Instant native read of the active system timezone ID
/// (Windows TZ KeyName on Windows, IANA TZ ID on Linux/Unix).
#[cfg(windows)]
pub fn get_current_timezone() -> String {
    use windows_sys::Win32::System::Time::{
        GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
    };

    unsafe {
        let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = std::mem::zeroed();
        let ret = GetDynamicTimeZoneInformation(&mut dtzi);
        if ret == u32::MAX {
            return "Unknown".into();
        }
        let key = wide_buf_to_string(&dtzi.TimeZoneKeyName);
        if !key.is_empty() {
            return key;
        }
        let std_name = wide_buf_to_string(&dtzi.StandardName);
        if !std_name.is_empty() {
            return std_name;
        }
    }
    "Unknown".into()
}

#[cfg(not(windows))]
pub fn get_current_timezone() -> String {
    if let Ok(link) = std::fs::read_link("/etc/localtime") {
        let s = link.to_string_lossy();
        if let Some((_, after)) = s.split_once("zoneinfo/") {
            let trimmed = after
                .trim()
                .trim_start_matches("posix/")
                .trim_start_matches("right/");
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Ok(content) = std::fs::read_to_string("/etc/timezone") {
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("TZ")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "UTC".into())
}

#[cfg(windows)]
pub fn get_current_utc_offset_minutes() -> Option<i32> {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    unsafe {
        let mut tzi: TIME_ZONE_INFORMATION = std::mem::zeroed();
        if GetTimeZoneInformation(&mut tzi) == u32::MAX {
            return None;
        }
        Some(-tzi.Bias)
    }
}

#[cfg(not(windows))]
pub fn get_current_utc_offset_minutes() -> Option<i32> {
    None
}

/// Parses UTC offset strings like `"+01:00"`, `"-05:00"`, `"+0330"`, `"UTC+2"` into minutes.
pub fn parse_utc_offset_minutes(raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(open) = trimmed.find("(UTC") {
        let after = &trimmed[open + 4..];
        if let Some(close) = after.find(')') {
            let inside = after[..close].trim();
            if inside.is_empty() {
                return Some(0);
            }
            return parse_utc_offset_minutes(inside);
        }
    }

    let s = trimmed
        .trim_start_matches("UTC")
        .trim_start_matches("GMT")
        .trim();
    if s.is_empty() {
        return Some(0);
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (-1, r)
    } else {
        (1, s)
    };

    let (hours, mins) = if let Some((h, m)) = rest.split_once(':') {
        (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?)
    } else if rest.len() == 4 {
        (rest[0..2].parse::<i32>().ok()?, rest[2..4].parse::<i32>().ok()?)
    } else if rest.len() <= 2 {
        (rest.parse::<i32>().ok()?, 0)
    } else {
        return None;
    };

    if hours.abs() > 14 || mins >= 60 {
        return None;
    }
    Some(sign * (hours * 60 + mins))
}

#[cfg(windows)]
fn enumerate_installed_windows_tz() -> Vec<InstalledTz> {
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows_sys::Win32::System::Time::{
        EnumDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
    };

    let mut list = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
        let status = unsafe { EnumDynamicTimeZoneInformation(index, &mut dtzi) };
        if status == ERROR_NO_MORE_ITEMS || index > 500 {
            break;
        }
        index += 1;
        if status != 0 {
            continue;
        }
        let key_name = wide_buf_to_string(&dtzi.TimeZoneKeyName);
        if key_name.is_empty() {
            continue;
        }
        let std_offset_minutes = -dtzi.Bias;
        let observes_dst = dtzi.StandardDate.wMonth != 0 && dtzi.DaylightDate.wMonth != 0;
        list.push(InstalledTz {
            key_name,
            std_offset_minutes,
            observes_dst,
            raw: Some(dtzi),
        });
    }
    list
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn enumerate_installed_windows_tz() -> Vec<InstalledTz> {
    WINDOWS_TZ_STD_OFFSETS
        .iter()
        .map(|&(name, off)| InstalledTz {
            key_name: name.to_string(),
            std_offset_minutes: off,
            observes_dst: !name.starts_with("UTC"),
        })
        .collect()
}

#[cfg(windows)]
fn enable_timezone_privilege() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let priv_name: Vec<u16> = OsStr::new("SeTimeZonePrivilege")
        .encode_wide()
        .chain(Some(0))
        .collect();

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }

        let mut luid: LUID = std::mem::zeroed();
        let lookup_ok =
            LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) != 0;
        if !lookup_ok {
            CloseHandle(token);
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let adj_ok = AdjustTokenPrivileges(
            token,
            0,
            &tp,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0;
        let err = GetLastError();
        CloseHandle(token);
        adj_ok && err == 0
    }
}

#[cfg(windows)]
pub fn broadcast_intl_change() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendNotifyMessageW, HWND_BROADCAST, WM_SETTINGCHANGE,
    };
    let intl: Vec<u16> = OsStr::new("intl").encode_wide().chain(Some(0)).collect();
    unsafe {
        SendNotifyMessageW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, intl.as_ptr() as isize);
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn broadcast_intl_change() {}

#[cfg(windows)]
fn set_timezone_native_dynamic(
    dtzi: &windows_sys::Win32::System::Time::DYNAMIC_TIME_ZONE_INFORMATION,
) -> bool {
    use windows_sys::Win32::System::Time::SetDynamicTimeZoneInformation;

    let _ = enable_timezone_privilege();
    let ok = unsafe { SetDynamicTimeZoneInformation(dtzi) != 0 };
    if ok {
        broadcast_intl_change();
    }
    ok
}

#[cfg(windows)]
fn set_timezone_native_offset_fallback(tz_key_name: &str, offset_minutes: i32) -> bool {
    use windows_sys::Win32::System::Time::{
        SetDynamicTimeZoneInformation, SetTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
        TIME_ZONE_INFORMATION,
    };

    let _ = enable_timezone_privilege();
    let mut std_buf = [0u16; 32];
    for (i, ch) in tz_key_name.encode_utf16().take(31).enumerate() {
        std_buf[i] = ch;
    }
    let key_buf = copy_str_to_wide128(tz_key_name);

    let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    dtzi.Bias = -offset_minutes;
    dtzi.StandardName = std_buf;
    dtzi.DaylightName = std_buf;
    dtzi.TimeZoneKeyName = key_buf;
    dtzi.DynamicDaylightTimeDisabled = 1;

    if unsafe { SetDynamicTimeZoneInformation(&dtzi) != 0 } {
        broadcast_intl_change();
        return true;
    }

    let mut tzi: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    tzi.Bias = -offset_minutes;
    tzi.StandardName = std_buf;
    tzi.DaylightName = std_buf;
    let ok = unsafe { SetTimeZoneInformation(&tzi) != 0 };
    if ok {
        broadcast_intl_change();
    }
    ok
}

fn regional_siblings_and_offset(win_tz: &str) -> (&'static [&'static str], Option<i32>) {
    match win_tz {
        "W. Europe Standard Time"
        | "Romance Standard Time"
        | "Central Europe Standard Time"
        | "Central European Standard Time" => (
            &[
                "W. Europe Standard Time",
                "Romance Standard Time",
                "Central Europe Standard Time",
                "Central European Standard Time",
            ],
            Some(60),
        ),
        "W. Central Africa Standard Time" => (&["W. Central Africa Standard Time"], Some(60)),
        "Morocco Standard Time" => (&["Morocco Standard Time"], Some(0)),
        "GMT Standard Time" | "Greenwich Standard Time" => (
            &["GMT Standard Time", "Greenwich Standard Time", "UTC"],
            Some(0),
        ),
        "FLE Standard Time" | "GTB Standard Time" | "E. Europe Standard Time" => (
            &[
                "FLE Standard Time",
                "GTB Standard Time",
                "E. Europe Standard Time",
            ],
            Some(120),
        ),
        "Israel Standard Time" => (&["Israel Standard Time"], Some(120)),
        "Egypt Standard Time" | "South Africa Standard Time" => (
            &["South Africa Standard Time", "Egypt Standard Time"],
            Some(120),
        ),
        "Turkey Standard Time" | "Russian Standard Time" | "Belarus Standard Time" => (
            &[
                "Turkey Standard Time",
                "Russian Standard Time",
                "Belarus Standard Time",
            ],
            Some(180),
        ),
        "Arab Standard Time" => (&["Arab Standard Time"], Some(180)),
        "E. Africa Standard Time" => (&["E. Africa Standard Time"], Some(180)),
        "Iran Standard Time" => (&["Iran Standard Time"], Some(210)),
        "Arabian Standard Time"
        | "Azerbaijan Standard Time"
        | "Georgian Standard Time"
        | "Caucasus Standard Time" => (
            &[
                "Arabian Standard Time",
                "Azerbaijan Standard Time",
                "Georgian Standard Time",
                "Caucasus Standard Time",
            ],
            Some(240),
        ),
        "Pakistan Standard Time" | "West Asia Standard Time" => (
            &["West Asia Standard Time", "Pakistan Standard Time"],
            Some(300),
        ),
        "India Standard Time" => (&["India Standard Time"], Some(330)),
        "Bangladesh Standard Time" | "Central Asia Standard Time" => (
            &["Central Asia Standard Time", "Bangladesh Standard Time"],
            Some(360),
        ),
        "SE Asia Standard Time" => (&["SE Asia Standard Time"], Some(420)),
        "Singapore Standard Time" | "China Standard Time" | "Taipei Standard Time" => (
            &[
                "Singapore Standard Time",
                "China Standard Time",
                "Taipei Standard Time",
            ],
            Some(480),
        ),
        "W. Australia Standard Time" => (&["W. Australia Standard Time"], Some(480)),
        "Tokyo Standard Time" | "Korea Standard Time" => {
            (&["Tokyo Standard Time", "Korea Standard Time"], Some(540))
        }
        "Cen. Australia Standard Time" => (&["Cen. Australia Standard Time"], Some(570)),
        "AUS Eastern Standard Time" | "E. Australia Standard Time" => (
            &["AUS Eastern Standard Time", "E. Australia Standard Time"],
            Some(600),
        ),
        "New Zealand Standard Time" => (&["New Zealand Standard Time", "UTC+12"], Some(720)),
        "Eastern Standard Time" | "US Eastern Standard Time" => (
            &["Eastern Standard Time", "US Eastern Standard Time"],
            Some(-300),
        ),
        "SA Pacific Standard Time" => (&["SA Pacific Standard Time"], Some(-300)),
        "Central Standard Time" | "Central Standard Time (Mexico)" => (
            &["Central Standard Time", "Central Standard Time (Mexico)"],
            Some(-360),
        ),
        "Central America Standard Time" => (&["Central America Standard Time"], Some(-360)),
        "Mountain Standard Time" | "US Mountain Standard Time" => (
            &["Mountain Standard Time", "US Mountain Standard Time"],
            Some(-420),
        ),
        "Pacific Standard Time" | "Pacific Standard Time (Mexico)" => (
            &[
                "Pacific Standard Time",
                "Pacific Standard Time (Mexico)",
                "UTC-08",
            ],
            Some(-480),
        ),
        "Alaskan Standard Time" => (&["Alaskan Standard Time", "UTC-09"], Some(-540)),
        "Hawaiian Standard Time" => (&["Hawaiian Standard Time"], Some(-600)),
        "Atlantic Standard Time" => (&["Atlantic Standard Time"], Some(-240)),
        "Pacific SA Standard Time" | "Venezuela Standard Time" | "SA Western Standard Time" => (
            &[
                "SA Western Standard Time",
                "Pacific SA Standard Time",
                "Venezuela Standard Time",
            ],
            Some(-240),
        ),
        "Newfoundland Standard Time" => (&["Newfoundland Standard Time"], Some(-210)),
        "E. South America Standard Time"
        | "Argentina Standard Time"
        | "Montevideo Standard Time" => (
            &[
                "E. South America Standard Time",
                "Argentina Standard Time",
                "Montevideo Standard Time",
            ],
            Some(-180),
        ),
        "UTC" => (
            &["UTC", "GMT Standard Time", "Greenwich Standard Time"],
            Some(0),
        ),
        _ => (&[], None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TzRegion {
    Europe,
    Africa,
    MiddleEast,
    Asia,
    Oceania,
    NorthAmerica,
    SouthAmerica,
    Neutral,
    Unknown,
}

fn tz_region(win_tz: &str) -> TzRegion {
    match win_tz {
        "Cape Verde Standard Time"
        | "E. Africa Standard Time"
        | "Egypt Standard Time"
        | "Libya Standard Time"
        | "Mauritius Standard Time"
        | "Morocco Standard Time"
        | "Namibia Standard Time"
        | "Sao Tome Standard Time"
        | "South Africa Standard Time"
        | "South Sudan Standard Time"
        | "Sudan Standard Time"
        | "W. Central Africa Standard Time" => TzRegion::Africa,

        "Azores Standard Time"
        | "Astrakhan Standard Time"
        | "Belarus Standard Time"
        | "Central Europe Standard Time"
        | "Central European Standard Time"
        | "E. Europe Standard Time"
        | "FLE Standard Time"
        | "GMT Standard Time"
        | "Greenwich Standard Time"
        | "GTB Standard Time"
        | "Kaliningrad Standard Time"
        | "Romance Standard Time"
        | "Russia Time Zone 3"
        | "Russian Standard Time"
        | "Saratov Standard Time"
        | "Turkey Standard Time"
        | "Volgograd Standard Time"
        | "W. Europe Standard Time" => TzRegion::Europe,

        "Arab Standard Time"
        | "Arabian Standard Time"
        | "Arabic Standard Time"
        | "Azerbaijan Standard Time"
        | "Caucasus Standard Time"
        | "Georgian Standard Time"
        | "Iran Standard Time"
        | "Israel Standard Time"
        | "Jordan Standard Time"
        | "Middle East Standard Time"
        | "Syria Standard Time"
        | "West Bank Standard Time" => TzRegion::MiddleEast,

        "Afghanistan Standard Time"
        | "Altai Standard Time"
        | "Bangladesh Standard Time"
        | "Central Asia Standard Time"
        | "China Standard Time"
        | "Ekaterinburg Standard Time"
        | "India Standard Time"
        | "Kamchatka Standard Time"
        | "Korea Standard Time"
        | "Magadan Standard Time"
        | "Myanmar Standard Time"
        | "N. Central Asia Standard Time"
        | "Nepal Standard Time"
        | "North Asia East Standard Time"
        | "North Asia Standard Time"
        | "North Korea Standard Time"
        | "Omsk Standard Time"
        | "Pakistan Standard Time"
        | "Qyzylorda Standard Time"
        | "Russia Time Zone 10"
        | "Russia Time Zone 11"
        | "Sakhalin Standard Time"
        | "SE Asia Standard Time"
        | "Singapore Standard Time"
        | "Sri Lanka Standard Time"
        | "Taipei Standard Time"
        | "Tokyo Standard Time"
        | "Tomsk Standard Time"
        | "Transbaikal Standard Time"
        | "Ulaanbaatar Standard Time"
        | "Vladivostok Standard Time"
        | "W. Mongolia Standard Time"
        | "West Asia Standard Time"
        | "Yakutsk Standard Time" => TzRegion::Asia,

        "AUS Central Standard Time"
        | "Aus Central W. Standard Time"
        | "AUS Eastern Standard Time"
        | "Bougainville Standard Time"
        | "Cen. Australia Standard Time"
        | "Central Pacific Standard Time"
        | "Chatham Islands Standard Time"
        | "Dateline Standard Time"
        | "E. Australia Standard Time"
        | "Fiji Standard Time"
        | "Hawaiian Standard Time"
        | "Line Islands Standard Time"
        | "Lord Howe Standard Time"
        | "Marquesas Standard Time"
        | "New Zealand Standard Time"
        | "Norfolk Standard Time"
        | "Samoa Standard Time"
        | "Tasmania Standard Time"
        | "Tonga Standard Time"
        | "W. Australia Standard Time"
        | "West Pacific Standard Time" => TzRegion::Oceania,

        "Alaskan Standard Time"
        | "Alberta Standard Time"
        | "Aleutian Standard Time"
        | "Atlantic Standard Time"
        | "British Columbia Standard Time"
        | "Canada Central Standard Time"
        | "Central America Standard Time"
        | "Central Standard Time"
        | "Central Standard Time (Mexico)"
        | "Cuba Standard Time"
        | "Eastern Standard Time"
        | "Eastern Standard Time (Mexico)"
        | "Greenland Standard Time"
        | "Haiti Standard Time"
        | "Manitoba Standard Time"
        | "Mountain Standard Time"
        | "Mountain Standard Time (Mexico)"
        | "Newfoundland Standard Time"
        | "Pacific Standard Time"
        | "Pacific Standard Time (Mexico)"
        | "Saint Pierre Standard Time"
        | "Turks And Caicos Standard Time"
        | "US Eastern Standard Time"
        | "US Mountain Standard Time"
        | "Yukon Standard Time" => TzRegion::NorthAmerica,

        "Argentina Standard Time"
        | "Bahia Standard Time"
        | "Central Brazilian Standard Time"
        | "E. South America Standard Time"
        | "Easter Island Standard Time"
        | "Magallanes Standard Time"
        | "Montevideo Standard Time"
        | "Pacific SA Standard Time"
        | "Paraguay Standard Time"
        | "SA Eastern Standard Time"
        | "SA Pacific Standard Time"
        | "SA Western Standard Time"
        | "Tocantins Standard Time"
        | "Venezuela Standard Time" => TzRegion::SouthAmerica,

        "UTC"
        | "UTC+12"
        | "UTC+13"
        | "UTC-02"
        | "UTC-08"
        | "UTC-09"
        | "UTC-11"
        | "Mid-Atlantic Standard Time" => TzRegion::Neutral,

        _ => TzRegion::Unknown,
    }
}

#[allow(dead_code)]
fn order_candidates(
    installed: &[InstalledTz],
    preferred_win_tz: &str,
    utc_offset_hint: Option<&str>,
) -> Vec<InstalledTz> {
    let mut ordered: Vec<InstalledTz> = Vec::new();
    let push_unique = |list: &mut Vec<InstalledTz>, tz: &InstalledTz| {
        if !list
            .iter()
            .any(|x| x.key_name.eq_ignore_ascii_case(&tz.key_name))
        {
            list.push(tz.clone());
        }
    };

    if !preferred_win_tz.is_empty() {
        if let Some(exact) = installed
            .iter()
            .find(|t| t.key_name.eq_ignore_ascii_case(preferred_win_tz))
        {
            push_unique(&mut ordered, exact);
        }
    }

    let (siblings, known_offset) = if preferred_win_tz.is_empty() {
        (&[][..], None)
    } else {
        let (sibs, off) = regional_siblings_and_offset(preferred_win_tz);
        (sibs, off.or_else(|| windows_tz_std_offset(preferred_win_tz)))
    };
    for sib in siblings {
        if let Some(found) = installed
            .iter()
            .find(|t| t.key_name.eq_ignore_ascii_case(sib))
        {
            push_unique(&mut ordered, found);
        }
    }

    let wants_morocco = preferred_win_tz.eq_ignore_ascii_case("Morocco Standard Time");
    let target_region = tz_region(preferred_win_tz);
    if ordered.is_empty() {
        let target_offset =
            known_offset.or_else(|| utc_offset_hint.and_then(parse_utc_offset_minutes));
        if let Some(off_min) = target_offset {
            let allow_base = |t: &InstalledTz| {
                wants_morocco || !t.key_name.eq_ignore_ascii_case("Morocco Standard Time")
            };

            if !matches!(target_region, TzRegion::Unknown | TzRegion::Neutral) {
                for tz in installed.iter().filter(|t| {
                    allow_base(t)
                        && tz_region(&t.key_name) == target_region
                        && t.std_offset_minutes == off_min
                }) {
                    push_unique(&mut ordered, tz);
                }
            }

            if ordered.is_empty() {
                for tz in installed.iter().filter(|t| {
                    tz_region(&t.key_name) == TzRegion::Neutral && t.std_offset_minutes == off_min
                }) {
                    push_unique(&mut ordered, tz);
                }
            }

            if ordered.is_empty() && matches!(target_region, TzRegion::Unknown | TzRegion::Neutral) {
                let allow_generic = |t: &InstalledTz| {
                    allow_base(t) && tz_region(&t.key_name) != TzRegion::Africa
                };
                for tz in installed
                    .iter()
                    .filter(|t| allow_generic(t) && t.std_offset_minutes == off_min && t.observes_dst)
                {
                    push_unique(&mut ordered, tz);
                }
                for tz in installed
                    .iter()
                    .filter(|t| allow_generic(t) && t.std_offset_minutes == off_min)
                {
                    push_unique(&mut ordered, tz);
                }
            }
        }
    }

    ordered
}

/// Checks whether two timezone IDs represent the same timezone (exact, sibling, or mapped IANA).
pub fn are_equivalent_timezones(current_sys_tz: &str, target_iana_or_win: &str) -> bool {
    if current_sys_tz.eq_ignore_ascii_case(target_iana_or_win) {
        return true;
    }
    let mapped_target = iana_to_windows_timezone(target_iana_or_win).unwrap_or(target_iana_or_win);
    let mapped_current = iana_to_windows_timezone(current_sys_tz).unwrap_or(current_sys_tz);
    if mapped_current.eq_ignore_ascii_case(mapped_target) {
        return true;
    }
    let (sibs_a, off_a) = regional_siblings_and_offset(mapped_current);
    if sibs_a.iter().any(|s| s.eq_ignore_ascii_case(mapped_target)) {
        return true;
    }
    let (sibs_b, off_b) = regional_siblings_and_offset(mapped_target);
    if sibs_b
        .iter()
        .any(|s| s.eq_ignore_ascii_case(mapped_current))
    {
        return true;
    }
    let expected_off = off_b
        .or_else(|| windows_tz_std_offset(mapped_target))
        .or(off_a)
        .or_else(|| windows_tz_std_offset(mapped_current));
    if let (Some(live_off), Some(exp)) = (get_current_utc_offset_minutes(), expected_off) {
        if live_off == exp {
            return true;
        }
    }
    false
}

/// Apply the target timezone natively (Windows Win32 API / Linux atomic `/etc/localtime` symlink).
/// `target_iana` is used on Linux; `target_win` is used on Windows.
#[cfg(windows)]
pub fn set_system_timezone(
    _target_iana: &str,
    target_win: &str,
    utc_offset_hint: Option<&str>,
) -> Result<String, String> {
    let installed = enumerate_installed_windows_tz();
    let candidates = order_candidates(&installed, target_win, utc_offset_hint);

    for cand in &candidates {
        if let Some(ref raw_dtzi) = cand.raw {
            if set_timezone_native_dynamic(raw_dtzi) {
                return Ok(cand.key_name.clone());
            }
        }
    }

    let (_, known_offset) = regional_siblings_and_offset(target_win);
    let target_offset = known_offset
        .or_else(|| windows_tz_std_offset(target_win))
        .or_else(|| utc_offset_hint.and_then(parse_utc_offset_minutes));
    if let Some(off_min) = target_offset {
        let label = if !target_win.is_empty() {
            target_win.to_string()
        } else {
            let sign = if off_min >= 0 { '+' } else { '-' };
            let abs = off_min.abs();
            format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
        };
        if set_timezone_native_offset_fallback(&label, off_min) {
            return Ok(label);
        }
    }

    Err(format!(
        "SetDynamicTimeZoneInformation failed for '{target_win}' (requires Administrator / SeTimeZonePrivilege)"
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_safe_iana_tz(tz: &str) -> bool {
    !tz.is_empty()
        && !tz.contains("..")
        && !tz.starts_with('/')
        && tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn set_system_timezone(
    target_iana: &str,
    _target_win: &str,
    _utc_offset_hint: Option<&str>,
) -> Result<String, String> {
    let iana = target_iana.trim();
    if !is_safe_iana_tz(iana) {
        return Err(format!("invalid IANA timezone '{iana}'"));
    }
    let candidates = [
        std::path::PathBuf::from("/var/db/timezone/zoneinfo").join(iana),
        std::path::PathBuf::from("/usr/share/zoneinfo").join(iana),
    ];
    let Some(zone_file) = candidates.into_iter().find(|p| p.exists()) else {
        return Err(format!("zoneinfo file for '{iana}' not found"));
    };
    let tmp_link = std::path::Path::new("/etc/.localtime.rcore-geoshield.tmp");
    let _ = std::fs::remove_file(tmp_link);
    std::os::unix::fs::symlink(&zone_file, tmp_link)
        .map_err(|e| format!("creating temp localtime symlink (needs root): {e}"))?;
    std::fs::rename(tmp_link, "/etc/localtime").map_err(|e| {
        let _ = std::fs::remove_file(tmp_link);
        format!("updating /etc/localtime: {e}")
    })?;
    #[cfg(target_os = "linux")]
    let _ = std::fs::write("/etc/timezone", format!("{iana}\n"));
    Ok(iana.to_string())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn set_system_timezone(
    target_iana: &str,
    _target_win: &str,
    _utc_offset_hint: Option<&str>,
) -> Result<String, String> {
    Ok(target_iana.to_string())
}

pub fn restore_system_timezone(original_tz: &str) {
    let orig = original_tz.trim();
    if orig.is_empty() || orig == "Unknown" {
        return;
    }
    let current = get_current_timezone();
    if current.eq_ignore_ascii_case(orig) {
        return;
    }
    let _ = set_system_timezone(orig, orig, None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geoshield::geo_data::{ALL_COUNTRY_METADATA, CLDR_IANA_TO_WINDOWS_TZ};
    use crate::geoshield::presets::{get_country_metadata, location_presets};

    #[test]
    fn parses_utc_offsets() {
        assert_eq!(parse_utc_offset_minutes("+01:00"), Some(60));
        assert_eq!(parse_utc_offset_minutes("-05:00"), Some(-300));
        assert_eq!(parse_utc_offset_minutes("+0330"), Some(210));
        assert_eq!(parse_utc_offset_minutes("UTC-8"), Some(-480));
    }

    #[test]
    fn all_cldr_tables_sorted_and_region_isolated() {
        assert!(CLDR_IANA_TO_WINDOWS_TZ.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(WINDOWS_TZ_STD_OFFSETS.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(ALL_COUNTRY_METADATA.windows(2).all(|w| w[0].0 < w[1].0));

        let installed = enumerate_installed_windows_tz();
        let eu = order_candidates(&installed, "W. Europe Standard Time", Some("+01:00"));
        assert!(!eu.is_empty());
        assert_eq!(eu[0].key_name, "W. Europe Standard Time");
        assert!(!eu
            .iter()
            .any(|c| c.key_name.eq_ignore_ascii_case("Morocco Standard Time")));

        for p in location_presets() {
            assert!(iana_to_windows_timezone(&p.iana_timezone).is_some());
            assert_eq!(
                get_country_metadata(&p.country_code).windows_geo_id,
                p.windows_geo_id
            );
        }
    }
}

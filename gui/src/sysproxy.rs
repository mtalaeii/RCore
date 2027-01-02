//! Cross-platform OS System Proxy management supporting selectable
//! HTTP + SOCKS5 (default, matching Throne/NekoRay/v2rayN), HTTP-only, or SOCKS5-only
//! modes on Linux (GNOME `gsettings` + KDE Plasma 5/6 `kioslaverc` + D-Bus reload)
//! and Windows (WinINet `INTERNET_OPTION_PER_CONNECTION_OPTION` + refresh).

use anyhow::Result;

use crate::profile::SystemProxyMode;

/// Apply OS-level System Proxy settings for the chosen mode (`Both`, `Http`, or `Socks5`).
/// When `http_is_mixed` is true (rcore / sing-box), `http_port` accepts both HTTP and SOCKS5.
pub fn enable(
    mode: SystemProxyMode,
    http_port: u16,
    socks_port: u16,
    http_is_mixed: bool,
) -> Result<String> {
    #[cfg(windows)]
    {
        enable_windows(mode, http_port, socks_port, http_is_mixed)
    }
    #[cfg(target_os = "linux")]
    {
        enable_linux(mode, http_port, socks_port, http_is_mixed)
    }
    #[cfg(target_os = "macos")]
    {
        enable_macos(mode, http_port, socks_port, http_is_mixed)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (mode, http_port, socks_port, http_is_mixed);
        Ok("System proxy toggle is not supported on this OS".into())
    }
}

/// Disable OS-level System Proxy cleanly.
pub fn disable() -> Result<String> {
    #[cfg(windows)]
    {
        disable_windows()
    }
    #[cfg(target_os = "linux")]
    {
        disable_linux()
    }
    #[cfg(target_os = "macos")]
    {
        disable_macos()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Ok("System proxy disabled".into())
    }
}

#[cfg(target_os = "macos")]
fn macos_list_network_services() -> Vec<String> {
    use std::process::{Command, Stdio};
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .stdin(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(String::from)
        .collect()
}

#[cfg(target_os = "macos")]
fn macos_ns(args: &[&str]) -> bool {
    use std::process::{Command, Stdio};
    Command::new("/usr/sbin/networksetup")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn enable_macos(
    mode: SystemProxyMode,
    http_port: u16,
    socks_port: u16,
    _http_is_mixed: bool,
) -> Result<String> {
    use anyhow::bail;
    let services = macos_list_network_services();
    if services.is_empty() {
        bail!("no active macOS network services found via networksetup");
    }

    let enable_http = matches!(mode, SystemProxyMode::Both | SystemProxyMode::Http);
    let enable_socks = matches!(mode, SystemProxyMode::Both | SystemProxyMode::Socks5);
    let hp_s = http_port.to_string();
    let sp_s = socks_port.to_string();

    let mut applied = 0usize;
    for svc in &services {
        let mut ok = false;
        if enable_http {
            ok |= macos_ns(&["-setwebproxy", svc, "127.0.0.1", &hp_s]);
            let _ = macos_ns(&["-setwebproxystate", svc, "on"]);
            let _ = macos_ns(&["-setsecurewebproxy", svc, "127.0.0.1", &hp_s]);
            let _ = macos_ns(&["-setsecurewebproxystate", svc, "on"]);
        } else {
            let _ = macos_ns(&["-setwebproxystate", svc, "off"]);
            let _ = macos_ns(&["-setsecurewebproxystate", svc, "off"]);
        }

        if enable_socks {
            ok |= macos_ns(&["-setsocksfirewallproxy", svc, "127.0.0.1", &sp_s]);
            let _ = macos_ns(&["-setsocksfirewallproxystate", svc, "on"]);
        } else {
            let _ = macos_ns(&["-setsocksfirewallproxystate", svc, "off"]);
        }

        let _ = macos_ns(&[
            "-setproxybypassdomains",
            svc,
            "127.0.0.1",
            "localhost",
            "*.local",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]);
        if ok {
            applied += 1;
        }
    }

    if applied == 0 {
        bail!("failed to configure macOS system proxy via networksetup");
    }
    let summary = match mode {
        SystemProxyMode::Both => format!("HTTP :{http_port}, SOCKS5 :{socks_port}"),
        SystemProxyMode::Http => format!("HTTP :{http_port}"),
        SystemProxyMode::Socks5 => format!("SOCKS5 :{socks_port}"),
    };
    Ok(format!(
        "macOS system proxy enabled across {applied} service(s) ({mode}: {summary})"
    ))
}

#[cfg(target_os = "macos")]
fn disable_macos() -> Result<String> {
    let services = macos_list_network_services();
    for svc in &services {
        let _ = macos_ns(&["-setwebproxystate", svc, "off"]);
        let _ = macos_ns(&["-setsecurewebproxystate", svc, "off"]);
        let _ = macos_ns(&["-setsocksfirewallproxystate", svc, "off"]);
    }
    Ok(format!(
        "macOS system proxy disabled across {} service(s)",
        services.len()
    ))
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn enable_windows(
    mode: SystemProxyMode,
    http_port: u16,
    socks_port: u16,
    http_is_mixed: bool,
) -> Result<String> {
    use anyhow::bail;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    };

    // Plain `127.0.0.1:PORT` when using a mixed port (like Throne/NekoRay/v2rayN/sing-box)
    // works across WinINet, WinHTTP, Edge/Chrome, and Telegram Desktop ("Use system proxy").
    let proxy_server = match mode {
        SystemProxyMode::Both if http_is_mixed || http_port == socks_port => {
            format!("127.0.0.1:{http_port}")
        }
        SystemProxyMode::Both => format!(
            "http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"
        ),
        SystemProxyMode::Http => format!("http=127.0.0.1:{http_port};https=127.0.0.1:{http_port}"),
        SystemProxyMode::Socks5 => format!("socks=127.0.0.1:{socks_port}"),
    };
    let proxy_override = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    let mut w_server = to_wide(&proxy_server);
    let mut w_bypass = to_wide(proxy_override);

    unsafe {
        let mut options: [INTERNET_PER_CONN_OPTIONW; 3] = std::mem::zeroed();
        options[0].dwOption = INTERNET_PER_CONN_FLAGS;
        options[0].Value.dwValue = PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT;

        options[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        options[1].Value.pszValue = w_server.as_mut_ptr();

        options[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
        options[2].Value.pszValue = w_bypass.as_mut_ptr();

        let mut list: INTERNET_PER_CONN_OPTION_LISTW = std::mem::zeroed();
        list.dwSize = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        list.pszConnection = std::ptr::null_mut();
        list.dwOptionCount = options.len() as u32;
        list.pOptions = options.as_mut_ptr();

        let ok = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &list as *const _ as *const _,
            list.dwSize,
        );
        if ok == 0 {
            bail!(
                "InternetSetOptionW(PER_CONNECTION_OPTION) failed with Win32 error {}",
                GetLastError()
            );
        }

        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }

    Ok(format!("Windows system proxy enabled ({proxy_server})"))
}

#[cfg(windows)]
fn disable_windows() -> Result<String> {
    use anyhow::bail;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_OPTION_LISTW, PROXY_TYPE_DIRECT,
    };

    unsafe {
        let mut options: [INTERNET_PER_CONN_OPTIONW; 1] = std::mem::zeroed();
        options[0].dwOption = INTERNET_PER_CONN_FLAGS;
        options[0].Value.dwValue = PROXY_TYPE_DIRECT;

        let mut list: INTERNET_PER_CONN_OPTION_LISTW = std::mem::zeroed();
        list.dwSize = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        list.pszConnection = std::ptr::null_mut();
        list.dwOptionCount = 1;
        list.pOptions = options.as_mut_ptr();

        let ok = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &list as *const _ as *const _,
            list.dwSize,
        );
        if ok == 0 {
            bail!(
                "InternetSetOptionW(disable) failed with Win32 error {}",
                GetLastError()
            );
        }

        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }

    Ok("Windows system proxy disabled".into())
}

#[cfg(target_os = "linux")]
const LINUX_IGNORE_HOSTS_GSETTINGS: &str =
    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']";
#[cfg(target_os = "linux")]
const LINUX_NO_PROXY_KDE: &str =
    "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

#[cfg(target_os = "linux")]
fn run_cmd_ok(bin: &str, args: &[&str]) -> bool {
    std::process::Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn notify_kde_reload() {
    let _ = run_cmd_ok(
        "dbus-send",
        &[
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ],
    );
    let _ = run_cmd_ok(
        "dbus-send",
        &[
            "--type=signal",
            "--dest=org.kde.kded6",
            "/kded",
            "org.kde.kded6.reloadConfiguration",
        ],
    );
    let _ = run_cmd_ok(
        "dbus-send",
        &[
            "--type=signal",
            "--dest=org.kde.kded5",
            "/kded",
            "org.kde.kded5.reloadConfiguration",
        ],
    );
}

#[cfg(target_os = "linux")]
fn write_kioslaverc_fallback(entries: &[(&str, &str)]) -> bool {
    let cfg_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")));
    let Some(cfg_dir) = cfg_dir else {
        return false;
    };
    let path = cfg_dir.join("kioslaverc");
    if !path.exists() {
        return false;
    }
    let Ok(content) = std::fs::read_to_string(&path) else {
        return false;
    };

    let mut out = Vec::new();
    let mut in_proxy_section = false;
    let mut seen_section = false;
    let mut written = std::collections::HashSet::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_proxy_section {
                for (k, v) in entries {
                    if !written.contains(*k) {
                        out.push(format!("{k}={v}"));
                    }
                }
            }
            in_proxy_section = trimmed == "[Proxy Settings]";
            if in_proxy_section {
                seen_section = true;
            }
            out.push(line.to_string());
            continue;
        }
        if in_proxy_section {
            if let Some((k, _)) = line.split_once('=') {
                let k_trim = k.trim();
                if let Some((_, new_val)) = entries.iter().find(|(ek, _)| *ek == k_trim) {
                    out.push(format!("{k_trim}={new_val}"));
                    written.insert(k_trim);
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }

    if in_proxy_section {
        for (k, v) in entries {
            if !written.contains(*k) {
                out.push(format!("{k}={v}"));
            }
        }
    } else if !seen_section {
        out.push(String::new());
        out.push("[Proxy Settings]".into());
        for (k, v) in entries {
            out.push(format!("{k}={v}"));
        }
    }

    let mut text = out.join("\n");
    text.push('\n');
    std::fs::write(&path, text).is_ok()
}

#[cfg(target_os = "linux")]
fn enable_linux(
    mode: SystemProxyMode,
    http_port: u16,
    socks_port: u16,
    _http_is_mixed: bool,
) -> Result<String> {
    let mut applied = Vec::new();

    let (eff_http, eff_socks) = match mode {
        SystemProxyMode::Both => (Some(http_port), Some(socks_port)),
        SystemProxyMode::Http => (Some(http_port), None),
        SystemProxyMode::Socks5 => (None, Some(socks_port)),
    };

    // 1. GNOME / Cinnamon / Budgie / GTK / GIO / Firefox / Chromium (`gsettings`)
    if run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "manual"]) {
        let same_port = eff_http.is_some() && eff_http == eff_socks;
        let _ = run_cmd_ok(
            "gsettings",
            &[
                "set",
                "org.gnome.system.proxy",
                "use-same-proxy",
                if same_port { "true" } else { "false" },
            ],
        );
        let _ = run_cmd_ok(
            "gsettings",
            &[
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                LINUX_IGNORE_HOSTS_GSETTINGS,
            ],
        );

        if let Some(hp) = eff_http {
            let hp_s = hp.to_string();
            for proto in [
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.ftp",
            ] {
                let _ = run_cmd_ok("gsettings", &["set", proto, "host", "127.0.0.1"]);
                let _ = run_cmd_ok("gsettings", &["set", proto, "port", &hp_s]);
            }
        } else {
            for proto in [
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.ftp",
            ] {
                let _ = run_cmd_ok("gsettings", &["set", proto, "host", ""]);
                let _ = run_cmd_ok("gsettings", &["set", proto, "port", "0"]);
            }
        }

        if let Some(sp) = eff_socks {
            let sp_s = sp.to_string();
            let _ = run_cmd_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
            );
            let _ = run_cmd_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "port", &sp_s],
            );
        } else {
            let _ = run_cmd_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "host", ""],
            );
            let _ = run_cmd_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "port", "0"],
            );
        }
        applied.push("GNOME");
    }

    // 2. KDE Plasma 5 & 6 (`kwriteconfig6` / `kwriteconfig5` + `kioslaverc` + D-Bus reload)
    let http_val = eff_http
        .map(|p| format!("http://127.0.0.1:{p}"))
        .unwrap_or_default();
    let socks_val = eff_socks
        .map(|p| format!("socks://127.0.0.1:{p}"))
        .unwrap_or_default();
    let kde_entries: [(&str, &str); 7] = [
        ("ProxyType", "1"),
        ("httpProxy", &http_val),
        ("httpsProxy", &http_val),
        ("ftpProxy", &http_val),
        ("socksProxy", &socks_val),
        ("NoProxyFor", LINUX_NO_PROXY_KDE),
        ("ReversedException", "false"),
    ];

    let mut kde_ok = false;
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd_ok(
            kwrite,
            &[
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
                "1",
            ],
        ) {
            for (k, v) in &kde_entries[1..] {
                let _ = run_cmd_ok(
                    kwrite,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        k,
                        v,
                    ],
                );
            }
            kde_ok = true;
            break;
        }
    }
    if !kde_ok {
        kde_ok = write_kioslaverc_fallback(&kde_entries);
    }
    if kde_ok {
        notify_kde_reload();
        applied.push("KDE");
    }

    if applied.is_empty() {
        Ok(format!(
            "No GNOME/KDE desktop proxy daemon detected; configure apps manually ({mode}: HTTP :{http_port}, SOCKS5 :{socks_port})"
        ))
    } else {
        Ok(format!(
            "Linux system proxy enabled on {} ({mode}: HTTP :{http_port}, SOCKS5 :{socks_port})",
            applied.join("+")
        ))
    }
}

#[cfg(target_os = "linux")]
fn disable_linux() -> Result<String> {
    let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "none"]);

    let mut kde_ok = false;
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd_ok(
            kwrite,
            &[
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
                "0",
            ],
        ) {
            kde_ok = true;
            break;
        }
    }
    if !kde_ok {
        kde_ok = write_kioslaverc_fallback(&[("ProxyType", "0")]);
    }
    if kde_ok {
        notify_kde_reload();
    }
    Ok("Linux system proxy disabled".into())
}

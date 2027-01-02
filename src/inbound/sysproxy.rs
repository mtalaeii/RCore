//! Cross-platform OS System Proxy configuration with RAII cleanup (`SystemProxyGuard`).
//!
//! - **Windows**: Uses native Win32 `WinINet` (`INTERNET_OPTION_PER_CONNECTION_OPTION` +
//!   `INTERNET_OPTION_SETTINGS_CHANGED` + `INTERNET_OPTION_REFRESH`) so Windows Settings,
//!   browsers, WinHTTP, and apps like Telegram Desktop ("Use system proxy") detect it
//!   immediately without external binaries.
//! - **Linux**: Configures both GNOME/GTK (`gsettings` `org.gnome.system.proxy`) and
//!   KDE Plasma 5/6 (`kwriteconfig6`/`kwriteconfig5` + `~/.config/kioslaverc` + D-Bus
//!   `reparseSlaveConfiguration` / `kded` reload signals) so Qt/Telegram, KDE, GTK,
//!   Firefox, and Chromium detect changes immediately. Also handles `SUDO_USER` when
//!   launched via `sudo`.

use std::net::SocketAddr;

use anyhow::Result;

use crate::{log_info, log_warn};

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProxyTarget {
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    /// True when `http_port` is served by a `mixed` inbound (handles both HTTP and SOCKS5).
    pub http_is_mixed: bool,
}

impl SystemProxyTarget {
    pub fn is_empty(&self) -> bool {
        self.http_port.is_none() && self.socks_port.is_none()
    }

    pub fn from_inbounds(inbounds: &[crate::config::InboundConfig]) -> Self {
        use crate::config::InboundConfig;
        let mut target = Self::default();
        for ib in inbounds {
            match ib {
                InboundConfig::Mixed {
                    listen,
                    set_system_proxy: true,
                    ..
                } => {
                    let p = listen.port();
                    target.http_port = Some(p);
                    if target.socks_port.is_none() {
                        target.socks_port = Some(p);
                    }
                    target.http_is_mixed = true;
                }
                InboundConfig::Http {
                    listen,
                    set_system_proxy: true,
                    ..
                } => {
                    if target.http_port.is_none() {
                        target.http_port = Some(listen.port());
                    }
                }
                InboundConfig::Socks {
                    listen,
                    set_system_proxy: true,
                    ..
                } => {
                    target.socks_port = Some(listen.port());
                }
                _ => {}
            }
        }
        target
    }

    #[allow(dead_code)]
    pub fn from_addrs(http: Option<SocketAddr>, socks: Option<SocketAddr>, mixed: bool) -> Self {
        Self {
            http_port: http.map(|a| a.port()),
            socks_port: socks.map(|a| a.port()),
            http_is_mixed: mixed,
        }
    }
}

/// RAII guard that restores/disables OS System Proxy cleanly when dropped.
pub struct SystemProxyGuard {
    active: bool,
}

impl SystemProxyGuard {
    pub fn enable(target: SystemProxyTarget) -> Result<Self> {
        if target.is_empty() {
            return Ok(Self { active: false });
        }
        let summary = enable_os(target)?;
        log_info!("sysproxy", "{summary}");
        Ok(Self { active: true })
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            match disable_os() {
                Ok(msg) => log_info!("sysproxy", "{msg}"),
                Err(e) => log_warn!("sysproxy", "failed to restore system proxy on exit: {e:#}"),
            }
        }
    }
}

pub fn enable_os(target: SystemProxyTarget) -> Result<String> {
    #[cfg(windows)]
    {
        enable_windows(target)
    }
    #[cfg(target_os = "linux")]
    {
        enable_linux(target)
    }
    #[cfg(target_os = "macos")]
    {
        enable_macos(target)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = target;
        Ok("system proxy is not supported on this OS".into())
    }
}

pub fn disable_os() -> Result<String> {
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
        Ok("system proxy disabled".into())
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
fn macos_ns_run(args: &[&str]) -> bool {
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
fn enable_macos(target: SystemProxyTarget) -> Result<String> {
    use anyhow::bail;
    let services = macos_list_network_services();
    if services.is_empty() {
        bail!("no active macOS network services found via networksetup");
    }

    let mut applied = 0usize;
    for svc in &services {
        let mut ok = false;
        if let Some(hp) = target.http_port {
            let hp_s = hp.to_string();
            ok |= macos_ns_run(&["-setwebproxy", svc, "127.0.0.1", &hp_s]);
            let _ = macos_ns_run(&["-setwebproxystate", svc, "on"]);
            let _ = macos_ns_run(&["-setsecurewebproxy", svc, "127.0.0.1", &hp_s]);
            let _ = macos_ns_run(&["-setsecurewebproxystate", svc, "on"]);
        } else {
            let _ = macos_ns_run(&["-setwebproxystate", svc, "off"]);
            let _ = macos_ns_run(&["-setsecurewebproxystate", svc, "off"]);
        }

        if let Some(sp) = target.socks_port {
            let sp_s = sp.to_string();
            ok |= macos_ns_run(&["-setsocksfirewallproxy", svc, "127.0.0.1", &sp_s]);
            let _ = macos_ns_run(&["-setsocksfirewallproxystate", svc, "on"]);
        } else {
            let _ = macos_ns_run(&["-setsocksfirewallproxystate", svc, "off"]);
        }

        let _ = macos_ns_run(&[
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
    Ok(format!(
        "macOS system proxy enabled across {applied} network service(s) (HTTP={:?}, SOCKS5={:?})",
        target.http_port, target.socks_port
    ))
}

#[cfg(target_os = "macos")]
fn disable_macos() -> Result<String> {
    let services = macos_list_network_services();
    for svc in &services {
        let _ = macos_ns_run(&["-setwebproxystate", svc, "off"]);
        let _ = macos_ns_run(&["-setsecurewebproxystate", svc, "off"]);
        let _ = macos_ns_run(&["-setsocksfirewallproxystate", svc, "off"]);
    }
    Ok(format!(
        "macOS system proxy disabled across {} network service(s)",
        services.len()
    ))
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn enable_windows(target: SystemProxyTarget) -> Result<String> {
    use anyhow::bail;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    };

    let proxy_server = match (target.http_port, target.socks_port, target.http_is_mixed) {
        // Mixed port (or same port for HTTP & SOCKS5): plain `127.0.0.1:PORT` matches
        // Throne/NekoRay/v2rayN/sing-box and works universally across WinINet, WinHTTP,
        // Chromium, Edge, and Telegram Desktop.
        (Some(hp), Some(sp), _) if hp == sp => format!("127.0.0.1:{hp}"),
        (Some(hp), _, true) => format!("127.0.0.1:{hp}"),
        (Some(hp), Some(sp), false) => {
            format!("http=127.0.0.1:{hp};https=127.0.0.1:{hp};socks=127.0.0.1:{sp}")
        }
        (Some(hp), None, false) => format!("http=127.0.0.1:{hp};https=127.0.0.1:{hp}"),
        (None, Some(sp), _) => format!("socks=127.0.0.1:{sp}"),
        (None, None, _) => bail!("no HTTP/SOCKS/Mixed port available for system proxy"),
    };

    let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
    let mut w_server = to_wide(&proxy_server);
    let mut w_bypass = to_wide(bypass);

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
struct LinuxDesktopCtx {
    sudo_user: Option<String>,
    dbus_addr: Option<String>,
    xdg_runtime_dir: Option<String>,
    config_home: Option<std::path::PathBuf>,
}

#[cfg(target_os = "linux")]
impl LinuxDesktopCtx {
    fn detect() -> Self {
        let is_root = unsafe { libc::geteuid() == 0 };
        let sudo_user = if is_root {
            std::env::var("SUDO_USER")
                .ok()
                .filter(|u| !u.is_empty() && u != "root")
        } else {
            None
        };
        let sudo_uid = if sudo_user.is_some() {
            std::env::var("SUDO_UID").ok().filter(|s| !s.is_empty())
        } else {
            None
        };

        let xdg_runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| sudo_uid.as_ref().map(|uid| format!("/run/user/{uid}")));

        let dbus_addr = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                xdg_runtime_dir
                    .as_ref()
                    .map(|dir| format!("unix:path={dir}/bus"))
            });

        let config_home = if let Some(ref user) = sudo_user {
            Some(std::path::PathBuf::from(format!("/home/{user}/.config")))
        } else if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            Some(std::path::PathBuf::from(xdg))
        } else {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        };

        Self {
            sudo_user,
            dbus_addr,
            xdg_runtime_dir,
            config_home,
        }
    }

    fn run_ok(&self, bin: &str, args: &[&str]) -> bool {
        let mut cmd = if let Some(ref user) = self.sudo_user {
            let mut c = std::process::Command::new("runuser");
            c.args(["-u", user, "--", bin]);
            c.args(args);
            c
        } else {
            let mut c = std::process::Command::new(bin);
            c.args(args);
            c
        };
        if let Some(ref dbus) = self.dbus_addr {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus);
        }
        if let Some(ref xdg) = self.xdg_runtime_dir {
            cmd.env("XDG_RUNTIME_DIR", xdg);
        }
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn notify_kde_reload(&self) {
        let _ = self.run_ok(
            "dbus-send",
            &[
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ],
        );
        let _ = self.run_ok(
            "dbus-send",
            &[
                "--type=signal",
                "--dest=org.kde.kded6",
                "/kded",
                "org.kde.kded6.reloadConfiguration",
            ],
        );
        let _ = self.run_ok(
            "dbus-send",
            &[
                "--type=signal",
                "--dest=org.kde.kded5",
                "/kded",
                "org.kde.kded5.reloadConfiguration",
            ],
        );
    }

    /// Fallback pure-Rust updater for `~/.config/kioslaverc` when `kwriteconfig6`/`kwriteconfig5`
    /// is not installed on a KDE desktop.
    fn write_kioslaverc_fallback(&self, entries: &[(&str, &str)]) -> bool {
        let Some(ref cfg_dir) = self.config_home else {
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
        let mut written_keys = std::collections::HashSet::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                if in_proxy_section {
                    for (k, v) in entries {
                        if !written_keys.contains(*k) {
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
                        written_keys.insert(k_trim);
                        continue;
                    }
                }
            }
            out.push(line.to_string());
        }

        if in_proxy_section {
            for (k, v) in entries {
                if !written_keys.contains(*k) {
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
}

#[cfg(target_os = "linux")]
const LINUX_IGNORE_HOSTS_GSETTINGS: &str =
    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']";
#[cfg(target_os = "linux")]
const LINUX_NO_PROXY_KDE: &str =
    "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

#[cfg(target_os = "linux")]
fn enable_linux(target: SystemProxyTarget) -> Result<String> {
    let ctx = LinuxDesktopCtx::detect();
    let mut applied = Vec::new();

    let http_port = target.http_port;
    let socks_port = target.socks_port.or(if target.http_is_mixed {
        target.http_port
    } else {
        None
    });

    // 1. GNOME / GTK / GIO / Chromium / Firefox / Electron (`gsettings`)
    if ctx.run_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "manual"]) {
        let same_port = http_port.is_some() && http_port == socks_port;
        let _ = ctx.run_ok(
            "gsettings",
            &[
                "set",
                "org.gnome.system.proxy",
                "use-same-proxy",
                if same_port { "true" } else { "false" },
            ],
        );
        let _ = ctx.run_ok(
            "gsettings",
            &[
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                LINUX_IGNORE_HOSTS_GSETTINGS,
            ],
        );

        if let Some(hp) = http_port {
            let hp_s = hp.to_string();
            for proto in [
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.ftp",
            ] {
                let _ = ctx.run_ok("gsettings", &["set", proto, "host", "127.0.0.1"]);
                let _ = ctx.run_ok("gsettings", &["set", proto, "port", &hp_s]);
            }
        } else {
            for proto in [
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.ftp",
            ] {
                let _ = ctx.run_ok("gsettings", &["set", proto, "host", ""]);
                let _ = ctx.run_ok("gsettings", &["set", proto, "port", "0"]);
            }
        }

        if let Some(sp) = socks_port {
            let sp_s = sp.to_string();
            let _ = ctx.run_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
            );
            let _ = ctx.run_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "port", &sp_s],
            );
        } else {
            let _ = ctx.run_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "host", ""],
            );
            let _ = ctx.run_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "port", "0"],
            );
        }
        applied.push("GNOME");
    }

    // 2. KDE Plasma 5 & 6 (`kwriteconfig6` / `kwriteconfig5` + `kioslaverc` + D-Bus reload)
    let http_val = http_port
        .map(|p| format!("http://127.0.0.1:{p}"))
        .unwrap_or_default();
    let socks_val = socks_port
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
        if ctx.run_ok(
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
                let _ = ctx.run_ok(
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
        kde_ok = ctx.write_kioslaverc_fallback(&kde_entries);
    }
    if kde_ok {
        ctx.notify_kde_reload();
        applied.push("KDE");
    }

    let desc = match (http_port, socks_port) {
        (Some(h), Some(s)) => format!("HTTP :{h}, SOCKS5 :{s}"),
        (Some(h), None) => format!("HTTP :{h}"),
        (None, Some(s)) => format!("SOCKS5 :{s}"),
        (None, None) => "none".into(),
    };

    if applied.is_empty() {
        Ok(format!(
            "no GNOME/KDE desktop proxy daemon detected; configure apps manually ({desc})"
        ))
    } else {
        Ok(format!(
            "Linux system proxy enabled on {} ({desc})",
            applied.join("+")
        ))
    }
}

#[cfg(target_os = "linux")]
fn disable_linux() -> Result<String> {
    let ctx = LinuxDesktopCtx::detect();
    let _ = ctx.run_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "none"]);

    let mut kde_ok = false;
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if ctx.run_ok(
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
        kde_ok = ctx.write_kioslaverc_fallback(&[("ProxyType", "0")]);
    }
    if kde_ok {
        ctx.notify_kde_reload();
    }
    Ok("Linux system proxy disabled".into())
}

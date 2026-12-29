//! Cross-platform OS System Proxy management supporting selectable
//! HTTP-only, SOCKS5-only, or Both (HTTP + SOCKS5) proxy modes on Linux & Windows.

use anyhow::Result;

use crate::profile::SystemProxyMode;

/// Apply OS-level System Proxy settings for the chosen mode (`Http`, `Socks5`, or `Both`).
pub fn enable(mode: SystemProxyMode, http_port: u16, socks_port: u16) -> Result<String> {
    #[cfg(windows)]
    {
        enable_windows(mode, http_port, socks_port)
    }
    #[cfg(target_os = "linux")]
    {
        enable_linux(mode, http_port, socks_port)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (mode, http_port, socks_port);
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
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok("System proxy disabled".into())
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn wininet_refresh() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
}

#[cfg(windows)]
fn enable_windows(mode: SystemProxyMode, http_port: u16, socks_port: u16) -> Result<String> {
    use anyhow::bail;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_DWORD, REG_SZ,
    };

    let proxy_server = match mode {
        SystemProxyMode::Http => format!("http=127.0.0.1:{http_port};https=127.0.0.1:{http_port}"),
        SystemProxyMode::Socks5 => format!("socks=127.0.0.1:{socks_port}"),
        SystemProxyMode::Both => format!(
            "http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"
        ),
    };
    let proxy_override = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";

    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
    let mut hkey: HKEY = std::ptr::null_mut();
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if st != 0 {
        bail!("RegOpenKeyExW failed with error code {st}");
    }

    let enable_val: u32 = 1;
    let v_enable = to_wide("ProxyEnable");
    let v_server = to_wide("ProxyServer");
    let v_override = to_wide("ProxyOverride");
    let w_server = to_wide(&proxy_server);
    let w_override = to_wide(proxy_override);

    unsafe {
        RegSetValueExW(
            hkey,
            v_enable.as_ptr(),
            0,
            REG_DWORD,
            &enable_val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );
        RegSetValueExW(
            hkey,
            v_server.as_ptr(),
            0,
            REG_SZ,
            w_server.as_ptr() as *const u8,
            (w_server.len() * 2) as u32,
        );
        RegSetValueExW(
            hkey,
            v_override.as_ptr(),
            0,
            REG_SZ,
            w_override.as_ptr() as *const u8,
            (w_override.len() * 2) as u32,
        );
        RegCloseKey(hkey);
    }
    wininet_refresh();
    Ok(format!("Windows system proxy enabled ({proxy_server})"))
}

#[cfg(windows)]
fn disable_windows() -> Result<String> {
    use anyhow::bail;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_DWORD,
    };

    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
    let mut hkey: HKEY = std::ptr::null_mut();
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if st != 0 {
        bail!("RegOpenKeyExW failed with error code {st}");
    }
    let enable_val: u32 = 0;
    let v_enable = to_wide("ProxyEnable");
    unsafe {
        RegSetValueExW(
            hkey,
            v_enable.as_ptr(),
            0,
            REG_DWORD,
            &enable_val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);
    }
    wininet_refresh();
    Ok("Windows system proxy disabled".into())
}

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
fn enable_linux(mode: SystemProxyMode, http_port: u16, socks_port: u16) -> Result<String> {
    let mut applied = Vec::new();
    let http_p = http_port.to_string();
    let socks_p = socks_port.to_string();

    // 1. GNOME / Cinnamon / Budgie (`gsettings`)
    if run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "'manual'"]) {
        match mode {
            SystemProxyMode::Http => {
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "port", &http_p]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "port", &http_p]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "host", "''"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "port", "0"]);
            }
            SystemProxyMode::Socks5 => {
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "host", "''"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "port", "0"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "host", "''"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "port", "0"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "port", &socks_p]);
            }
            SystemProxyMode::Both => {
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.http", "port", &http_p]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.https", "port", &http_p]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "host", "'127.0.0.1'"]);
                let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy.socks", "port", &socks_p]);
            }
        }
        applied.push("GNOME");
    }

    // 2. KDE Plasma (`kwriteconfig6` or `kwriteconfig5`)
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd_ok(kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"]) {
            let http_val = match mode {
                SystemProxyMode::Http | SystemProxyMode::Both => format!("http://127.0.0.1:{http_port}"),
                SystemProxyMode::Socks5 => String::new(),
            };
            let socks_val = match mode {
                SystemProxyMode::Socks5 | SystemProxyMode::Both => format!("socks://127.0.0.1:{socks_port}"),
                SystemProxyMode::Http => String::new(),
            };
            let _ = run_cmd_ok(kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &http_val]);
            let _ = run_cmd_ok(kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &http_val]);
            let _ = run_cmd_ok(kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &socks_val]);
            applied.push("KDE");
            break;
        }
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
    let _ = run_cmd_ok("gsettings", &["set", "org.gnome.system.proxy", "mode", "'none'"]);
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd_ok(kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"]) {
            break;
        }
    }
    Ok("Linux system proxy disabled".into())
}

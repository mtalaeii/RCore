//! Cross-platform automatic privilege elevation for TUN mode.
//!
//! - **Linux**: If not already `root` (`geteuid() != 0`), tries `sudo` first
//!   (prompts for the user's sudo password if they have sudo access); if `sudo`
//!   is unavailable or the user is not in sudoers, automatically falls back to
//!   `su` (prompts for the `root` password).
//! - **Windows**: If not already Administrator (`TokenElevation`), invokes the
//!   native Windows UAC elevation prompt (`ShellExecuteExW` with verb `"runas"`).

use anyhow::Result;

/// Ensure the process has privileges required to create a TUN interface and
/// configure system routes.
///
/// - Returns `Ok(None)` if the process is ALREADY elevated (continue running normally).
/// - Returns `Ok(Some(exit_code))` if an elevated child process was spawned and
///   finished (caller should exit with `exit_code`).
pub fn ensure_tun_privileges() -> Result<Option<i32>> {
    platform::ensure_tun_privileges()
}

/// POSIX-safe single-quote escaping so inline JSON strings (`-c '{...}'`)
/// survive `su -c '...'` verbatim with zero shell expansion.
#[allow(dead_code)]
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Windows `CommandLineToArgvW`-compatible argument quoting so inline JSON
/// strings (`-c '{...}'`) survive `ShellExecuteExW("runas", ...)` verbatim.
#[allow(dead_code)]
pub fn quote_win_arg(s: &str) -> String {
    if !s.is_empty() && !s.chars().any(|c| c == ' ' || c == '\t' || c == '"' || c == '\n') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(target_os = "linux")]
mod platform {
    use super::shell_quote;
    use std::ffi::OsString;
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use anyhow::{bail, Context, Result};

    use crate::{log_info, log_warn};

    fn find_in_path(bin: &str) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn run_via_sudo(sudo: &PathBuf, exe: &PathBuf, args: &[OsString]) -> Result<Option<i32>> {
        let status = Command::new(sudo)
            .arg("--preserve-env=RCORE_LINK,RCORE_LOG")
            .arg("env")
            .arg("RCORE_ELEVATED=1")
            .arg(exe)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .context("executing sudo for TUN elevation")?;
        Ok(Some(status.code().unwrap_or(1)))
    }

    fn run_via_su(su: &PathBuf, exe: &PathBuf, args: &[OsString]) -> Result<Option<i32>> {
        let mut parts = Vec::new();
        parts.push("RCORE_ELEVATED=1".to_string());
        for key in ["RCORE_LINK", "RCORE_LOG"] {
            if let Ok(val) = std::env::var(key) {
                parts.push(format!("{key}={}", shell_quote(&val)));
            }
        }
        parts.push("exec".to_string());
        parts.push(shell_quote(&exe.to_string_lossy()));
        for a in args {
            parts.push(shell_quote(&a.to_string_lossy()));
        }
        let cmdline = parts.join(" ");

        let status = Command::new(su)
            .arg("-c")
            .arg(&cmdline)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .context("executing su for root password elevation")?;
        Ok(Some(status.code().unwrap_or(1)))
    }

    /// Returns `true` if the current process already has effective `CAP_NET_ADMIN`
    /// (e.g., granted once via `setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep`).
    fn has_cap_net_admin() -> bool {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in status.lines() {
            if let Some(hex_str) = line.strip_prefix("CapEff:") {
                if let Ok(caps) = u64::from_str_radix(hex_str.trim(), 16) {
                    // Linux CAP_NET_ADMIN = bit 12
                    return (caps & (1u64 << 12)) != 0;
                }
            }
        }
        false
    }

    pub fn ensure_tun_privileges() -> Result<Option<i32>> {
        if unsafe { libc::geteuid() } == 0 || has_cap_net_admin() {
            return Ok(None);
        }
        if std::env::var_os("RCORE_ELEVATED").is_some() {
            bail!("TUN mode requires root privileges (CAP_NET_ADMIN), but elevation did not yield UID 0");
        }

        let exe = std::env::current_exe().context("resolving current rcore executable path")?;
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let has_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };

        if let Some(sudo) = find_in_path("sudo") {
            // 1. Passwordless sudo or already-cached timestamp?
            let cached = Command::new(&sudo)
                .arg("-n")
                .arg("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if cached {
                log_info!("core/elevate", "TUN mode requires root privileges — elevating via sudo");
                return run_via_sudo(&sudo, &exe, &args);
            }

            if !has_tty {
                bail!(
                    "TUN mode requires CAP_NET_ADMIN or root privileges, and no interactive terminal is available (grant capabilities once via `sudo setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep {}`, or run with pkexec/sudo)",
                    exe.display()
                );
            }

            // 2. Ask for user's sudo password via `sudo -v`. If the user has sudo
            //    access, this validates & caches the ticket so `run_via_sudo` won't
            //    prompt a second time. If the user is NOT in sudoers, `sudo -v` fails
            //    and we immediately fall back to `su` (root password).
            log_info!(
                "core/elevate",
                "TUN mode requires root privileges — trying sudo (enter your password)..."
            );
            let v_status = Command::new(&sudo)
                .arg("-v")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status();

            match v_status {
                Ok(st) if st.success() => {
                    return run_via_sudo(&sudo, &exe, &args);
                }
                Ok(st) if st.signal() == Some(libc::SIGINT) || st.code() == Some(130) => {
                    return Ok(Some(130));
                }
                _ => {
                    log_warn!(
                        "core/elevate",
                        "sudo unavailable or user lacks sudo privileges — falling back to 'su' (enter root password)"
                    );
                }
            }
        } else if !has_tty {
            bail!(
                "TUN mode requires CAP_NET_ADMIN or root privileges, and no interactive terminal is available (grant capabilities once via `setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep {}`)",
                exe.display()
            );
        } else {
            log_info!(
                "core/elevate",
                "TUN mode requires root privileges ('sudo' not installed) — requesting root password via 'su'"
            );
        }

        if let Some(su) = find_in_path("su") {
            return run_via_su(&su, &exe, &args);
        }

        bail!(
            "TUN mode requires root privileges, and neither 'sudo' nor 'su' was found in PATH (re-run as root or grant CAP_NET_ADMIN)"
        );
    }
}

#[cfg(windows)]
mod platform {
    use super::quote_win_arg;
    use std::ffi::OsStr;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use anyhow::{bail, Context, Result};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::log_info;

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_admin() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut _ as *mut _,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }

    pub fn ensure_tun_privileges() -> Result<Option<i32>> {
        if is_admin() {
            return Ok(None);
        }
        if std::env::var_os("RCORE_ELEVATED").is_some() {
            bail!("TUN mode requires Windows Administrator privileges, but elevation did not succeed");
        }

        let exe = std::env::current_exe().context("resolving current rcore.exe path")?;
        let params: String = std::env::args()
            .skip(1)
            .map(|a| quote_win_arg(&a))
            .collect::<Vec<_>>()
            .join(" ");

        log_info!(
            "core/elevate",
            "TUN mode requires Administrator privileges — requesting Windows UAC elevation..."
        );

        let verb_w = to_wide_null(OsStr::new("runas"));
        let file_w = to_wide_null(exe.as_os_str());
        let params_w = to_wide_null(OsStr::new(&params));

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = if params.is_empty() { null() } else { params_w.as_ptr() };
        sei.nShow = SW_SHOWNORMAL;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                bail!("Windows UAC Administrator prompt was cancelled by user (TUN requires Administrator privileges)");
            }
            return Err(std::io::Error::from_raw_os_error(err as i32))
                .context("ShellExecuteExW(runas) failed to request Administrator privileges");
        }

        let mut exit_code: u32 = 0;
        if !sei.hProcess.is_null() {
            unsafe {
                WaitForSingleObject(sei.hProcess, INFINITE);
                GetExitCodeProcess(sei.hProcess, &mut exit_code);
                CloseHandle(sei.hProcess);
            }
        }
        Ok(Some(exit_code as i32))
    }
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
mod platform {
    use anyhow::Result;

    pub fn ensure_tun_privileges() -> Result<Option<i32>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_shell_quote_preserves_inline_json() {
        let json = r#"{"outbounds":[{"tag":"a'b","server":"proxy.example.com"}]}"#;
        let quoted = shell_quote(json);
        assert!(quoted.starts_with('\''));
        assert!(quoted.ends_with('\''));
        assert!(quoted.contains(r#"a'\''b"#));
    }

    #[test]
    fn windows_quote_preserves_inline_json_and_paths() {
        let json = r#"{"tag":"proxy-out","server":"proxy.example.com"}"#;
        let q = quote_win_arg(json);
        assert!(q.starts_with('"') && q.ends_with('"'));
        assert!(q.contains(r#"\"tag\""#));
        assert_eq!(quote_win_arg("--tun"), "--tun");
        assert_eq!(quote_win_arg(r"C:\My Folder\"), r#""C:\My Folder\\""#);
    }
}

//! Cross-platform automatic privilege elevation for TUN mode.
//!
//! - **Linux**: If not already `root` (`geteuid() != 0`), tries `sudo` first
//!   (prompts for the user's sudo password if they have sudo access); if `sudo`
//!   is unavailable or the user is not in sudoers, automatically falls back to
//!   `su` (prompts for the `root` password).
//! - **Windows**: If not already Administrator (`TokenElevation`), invokes the
//!   native Windows UAC elevation prompt (`ShellExecuteExW` with verb `"runas"`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use anyhow::Result;

static ELEVATED_SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static ELEVATED_SHUTDOWN_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn elevated_shutdown_notify() -> &'static tokio::sync::Notify {
    ELEVATED_SHUTDOWN_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// Signal the elevated TUN worker to perform a clean shutdown (restore routes/DNS & exit).
#[allow(dead_code)]
pub fn trigger_elevated_shutdown() {
    ELEVATED_SHUTDOWN_FLAG.store(true, Ordering::Release);
    elevated_shutdown_notify().notify_waiters();
}

/// Wait until the non-elevated parent requests shutdown (or closes its control pipe).
#[allow(dead_code)]
pub async fn wait_elevated_shutdown() {
    let notify = elevated_shutdown_notify();
    let notified = notify.notified();
    if ELEVATED_SHUTDOWN_FLAG.load(Ordering::Acquire) {
        return;
    }
    notified.await;
}

/// Attach an elevated Windows worker to the parent's named log & control pipes
/// and hide/detach any console window so logs stream cleanly back to the parent
/// terminal (CLI) or `rcore-gui` without opening a second cmd window.
pub fn attach_elevated_session(log_pipe: &str, ctl_pipe: Option<&str>, force_color: bool) {
    platform::attach_elevated_session(log_pipe, ctl_pipe, force_color);
}

/// Windows only: install/update and start the one-time UAC elevation service (`RcoreElevationService`).
pub fn install_elevation_service() -> Result<()> {
    platform::install_elevation_service()
}

/// Windows only: Windows Service Control Manager entry point (`--service-worker`).
pub fn run_elevation_service() -> Result<()> {
    platform::run_elevation_service()
}

/// Ensure the process has privileges required for TUN mode and/or GeoShield OS sync.
///
/// - Returns `Ok(None)` if the process is ALREADY sufficiently privileged (continue running normally).
/// - Returns `Ok(Some(exit_code))` if an elevated child process was spawned and
///   finished (caller should exit with `exit_code`).
pub fn ensure_privileges(needs_tun: bool, needs_geoshield: bool) -> Result<Option<i32>> {
    if !needs_tun && !needs_geoshield {
        return Ok(None);
    }
    let reason = match (needs_tun, needs_geoshield) {
        (true, true) => "TUN + GeoShield",
        (true, false) => "TUN mode",
        (false, true) => "GeoShield (OS timezone/browser shield)",
        (false, false) => unreachable!(),
    };
    platform::ensure_privileges(needs_tun, needs_geoshield, reason)
}

#[allow(dead_code)]
pub fn ensure_tun_privileges() -> Result<Option<i32>> {
    ensure_privileges(true, false)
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

    /// Read effective Linux capabilities bitmask from `/proc/self/status`.
    fn effective_caps() -> u64 {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in status.lines() {
            if let Some(hex_str) = line.strip_prefix("CapEff:") {
                if let Ok(caps) = u64::from_str_radix(hex_str.trim(), 16) {
                    return caps;
                }
            }
        }
        0
    }

    /// Returns `true` if effective capabilities include `CAP_NET_ADMIN` (bit 12).
    fn has_cap_net_admin() -> bool {
        (effective_caps() & (1u64 << 12)) != 0
    }

    /// Returns `true` if effective capabilities include `CAP_DAC_OVERRIDE` (bit 1),
    /// allowing `/etc/localtime`, `/etc/timezone`, `/etc/opt/*/policies/...`, and `/run` writes.
    fn has_cap_dac_override() -> bool {
        (effective_caps() & (1u64 << 1)) != 0
    }

    pub fn attach_elevated_session(_log_pipe: &str, _ctl_pipe: Option<&str>, _force_color: bool) {}
    pub fn install_elevation_service() -> Result<()> {
        Ok(())
    }
    pub fn run_elevation_service() -> Result<()> {
        Ok(())
    }

    pub fn ensure_privileges(
        needs_tun: bool,
        needs_geoshield: bool,
        reason: &str,
    ) -> Result<Option<i32>> {
        let tun_ok = !needs_tun || has_cap_net_admin();
        let gs_ok = !needs_geoshield || has_cap_dac_override();
        if unsafe { libc::geteuid() } == 0 || (tun_ok && gs_ok) {
            return Ok(None);
        }
        if std::env::var_os("RCORE_ELEVATED").is_some() {
            bail!("{reason} requires root privileges, but elevation did not yield UID 0");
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
                log_info!(
                    "core/elevate",
                    "{reason} requires root privileges — elevating via sudo"
                );
                return run_via_sudo(&sudo, &exe, &args);
            }

            if !has_tty {
                bail!(
                    "{reason} requires CAP_NET_ADMIN/CAP_DAC_OVERRIDE or root privileges, and no interactive terminal is available (grant capabilities once via `sudo setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep {}`, or run with pkexec/sudo)",
                    exe.display()
                );
            }

            // 2. Ask for user's sudo password via `sudo -v`. If the user has sudo
            //    access, this validates & caches the ticket so `run_via_sudo` won't
            //    prompt a second time. If the user is NOT in sudoers, `sudo -v` fails
            //    and we immediately fall back to `su` (root password).
            log_info!(
                "core/elevate",
                "{reason} requires root privileges — trying sudo (enter your password)..."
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
                "{reason} requires CAP_NET_ADMIN/CAP_DAC_OVERRIDE or root privileges, and no interactive terminal is available (grant capabilities once via `setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep {}`)",
                exe.display()
            );
        } else {
            log_info!(
                "core/elevate",
                "{reason} requires root privileges ('sudo' not installed) — requesting root password via 'su'"
            );
        }

        if let Some(su) = find_in_path("su") {
            return run_via_su(&su, &exe, &args);
        }

        bail!(
            "{reason} requires root privileges, and neither 'sudo' nor 'su' was found in PATH (re-run as root or grant capabilities)"
        );
    }
}

#[cfg(windows)]
mod platform {
    use super::{quote_win_arg, trigger_elevated_shutdown};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use anyhow::{bail, Context, Result};
    use serde::{Deserialize, Serialize};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
        ERROR_SERVICE_ALREADY_RUNNING, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        NO_ERROR, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorDacl,
        TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileType, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_TYPE_PIPE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::Console::{
        FreeConsole, GetConsoleWindow, GetStdHandle, SetConsoleCtrlHandler, STD_INPUT_HANDLE,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, OpenSCManagerW,
        OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcessToken,
        SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    use crate::{log_debug, log_info, log_warn};

    const SERVICE_NAME: &str = "RcoreElevationService";
    const SERVICE_DISPLAY_NAME: &str = "rcore Elevation Helper Service";
    const SERVICE_PIPE_NAME: &str = r"\\.\pipe\rcore-svc-v1";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    static STOP_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static SVC_STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static SVC_STOP_EVENT: AtomicUsize = AtomicUsize::new(0);
    static SVC_STOP_FLAG: AtomicBool = AtomicBool::new(false);

    #[derive(Serialize, Deserialize)]
    struct ServiceRunRequest {
        caller_size: u64,
        args: Vec<String>,
        cwd: Option<String>,
        log_pipe: String,
        ctl_pipe: String,
        color: bool,
    }

    #[derive(Serialize, Deserialize)]
    struct ServiceRunResponse {
        ok: bool,
        #[serde(default)]
        pid: u32,
        #[serde(default)]
        error: Option<String>,
    }

    fn service_install_exe_path() -> PathBuf {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("rcore").join("rcore-service.exe")
    }

    fn current_exe_size() -> u64 {
        std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    fn make_local_pipe_sa(sd: &mut SECURITY_DESCRIPTOR) -> SECURITY_ATTRIBUTES {
        let sd_ok = unsafe {
            InitializeSecurityDescriptor(sd as *mut _ as PSECURITY_DESCRIPTOR, 1) != 0
                && SetSecurityDescriptorDacl(sd as *mut _ as PSECURITY_DESCRIPTOR, 1, null(), 0) != 0
        };
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok {
                sd as *mut _ as *mut _
            } else {
                null_mut()
            },
            bInheritHandle: 0,
        }
    }

    fn report_svc_status(state: u32, win32_exit: u32, wait_hint: u32) {
        let h = SVC_STATUS_HANDLE.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        if h.is_null() {
            return;
        }
        let controls = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            SetServiceStatus(h, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dwcontrol: u32,
        _dweventtype: u32,
        _lpeventdata: *mut core::ffi::c_void,
        _lpcontext: *mut core::ffi::c_void,
    ) -> u32 {
        match dwcontrol {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SVC_STOP_FLAG.store(true, Ordering::Release);
                report_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
                let ev = SVC_STOP_EVENT.load(Ordering::Acquire) as HANDLE;
                if !ev.is_null() {
                    SetEvent(ev);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    fn write_all_overlapped(pipe: HANDLE, data: &[u8]) {
        unsafe {
            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                return;
            }
            let mut offset = 0usize;
            while offset < data.len() {
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = ev;
                let mut written: u32 = 0;
                let ok = WriteFile(
                    pipe,
                    data[offset..].as_ptr(),
                    (data.len() - offset) as u32,
                    &mut written,
                    &mut ov,
                );
                let n = if ok != 0 {
                    written as usize
                } else if GetLastError() == ERROR_IO_PENDING {
                    if WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 {
                        CancelIoEx(pipe, &ov);
                        let _ = GetOverlappedResult(pipe, &ov, &mut written, 1);
                        break;
                    }
                    if GetOverlappedResult(pipe, &ov, &mut written, 1) != 0 {
                        written as usize
                    } else {
                        break;
                    }
                } else {
                    break;
                };
                if n == 0 {
                    break;
                }
                offset += n;
            }
            CloseHandle(ev);
        }
    }

    fn read_line_overlapped(pipe: HANDLE) -> Option<String> {
        unsafe {
            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                return None;
            }
            let mut out = Vec::with_capacity(512);
            let mut buf = [0u8; 1024];
            while out.len() < 65536 {
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = ev;
                let mut read_n: u32 = 0;
                let ok = ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, &mut read_n, &mut ov);
                let n = if ok != 0 {
                    read_n as usize
                } else if GetLastError() == ERROR_IO_PENDING {
                    if WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 {
                        CancelIoEx(pipe, &ov);
                        let _ = GetOverlappedResult(pipe, &ov, &mut read_n, 1);
                        break;
                    }
                    if GetOverlappedResult(pipe, &ov, &mut read_n, 1) != 0 {
                        read_n as usize
                    } else {
                        break;
                    }
                } else {
                    break;
                };
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if out.contains(&b'\n') {
                    break;
                }
            }
            CloseHandle(ev);
            if out.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&out).into_owned())
            }
        }
    }

    fn send_svc_response(pipe: HANDLE, resp: &ServiceRunResponse) {
        if let Ok(mut js) = serde_json::to_string(resp) {
            js.push('\n');
            write_all_overlapped(pipe, js.as_bytes());
        }
    }

    fn handle_service_client_pipe(pipe_raw: usize) {
        let pipe = pipe_raw as HANDLE;
        let Some(line) = read_line_overlapped(pipe) else {
            unsafe { CloseHandle(pipe) };
            return;
        };
        let req: ServiceRunRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                send_svc_response(
                    pipe,
                    &ServiceRunResponse {
                        ok: false,
                        pid: 0,
                        error: Some(format!("invalid request: {e}")),
                    },
                );
                unsafe { CloseHandle(pipe) };
                return;
            }
        };

        // Security guard: only allow `rcore` `run` or `geoshield` subcommands
        let allowed_cmd = req.args.iter().any(|a| a == "run" || a == "geoshield");
        if !allowed_cmd {
            send_svc_response(
                pipe,
                &ServiceRunResponse {
                    ok: false,
                    pid: 0,
                    error: Some("disallowed command".into()),
                },
            );
            unsafe { CloseHandle(pipe) };
            return;
        }

        // If the user upgraded `rcore.exe`, tell the caller so it refreshes the service binary once
        let my_size = current_exe_size();
        if req.caller_size != 0 && my_size != 0 && req.caller_size != my_size {
            send_svc_response(
                pipe,
                &ServiceRunResponse {
                    ok: false,
                    pid: 0,
                    error: Some("version_mismatch".into()),
                },
            );
            unsafe { CloseHandle(pipe) };
            return;
        }

        let Ok(self_exe) = std::env::current_exe() else {
            unsafe { CloseHandle(pipe) };
            return;
        };
        let mut cmd = std::process::Command::new(&self_exe);
        cmd.args(&req.args);
        cmd.arg("--elevate-log-pipe").arg(&req.log_pipe);
        cmd.arg("--elevate-ctl-pipe").arg(&req.ctl_pipe);
        if req.color {
            cmd.arg("--elevate-color");
        }
        if let Some(ref cwd) = req.cwd {
            cmd.current_dir(cwd);
        }
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());

        match cmd.spawn() {
            Ok(mut child) => {
                let pid = child.id();
                send_svc_response(
                    pipe,
                    &ServiceRunResponse {
                        ok: true,
                        pid,
                        error: None,
                    },
                );
                // Reap worker in background so handles never leak
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(e) => {
                send_svc_response(
                    pipe,
                    &ServiceRunResponse {
                        ok: false,
                        pid: 0,
                        error: Some(format!("spawn failed: {e}")),
                    },
                );
            }
        }
        unsafe { CloseHandle(pipe) };
    }

    unsafe extern "system" fn service_main(
        _argc: u32,
        _argv: *mut windows_sys::core::PWSTR,
    ) {
        let name_w = to_wide_null(OsStr::new(SERVICE_NAME));
        let h_status = RegisterServiceCtrlHandlerExW(
            name_w.as_ptr(),
            Some(service_ctrl_handler),
            null(),
        );
        if h_status.is_null() {
            return;
        }
        SVC_STATUS_HANDLE.store(h_status as usize, Ordering::Release);
        SVC_STOP_FLAG.store(false, Ordering::Release);
        report_svc_status(SERVICE_START_PENDING, NO_ERROR, 3000);

        let stop_ev = CreateEventW(null(), 1, 0, null());
        if stop_ev.is_null() {
            report_svc_status(SERVICE_STOPPED, 1, 0);
            return;
        }
        SVC_STOP_EVENT.store(stop_ev as usize, Ordering::Release);
        report_svc_status(SERVICE_RUNNING, NO_ERROR, 0);

        let pipe_w = to_wide_null(OsStr::new(SERVICE_PIPE_NAME));
        while !SVC_STOP_FLAG.load(Ordering::Acquire) {
            let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
            let sa = make_local_pipe_sa(&mut sd);
            let pipe = CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                16,
                8192,
                16384,
                0,
                &sa,
            );
            if pipe.is_null() || pipe == INVALID_HANDLE_VALUE {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }

            let conn_ev = CreateEventW(null(), 1, 0, null());
            if conn_ev.is_null() {
                CloseHandle(pipe);
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = conn_ev;

            let connected = if ConnectNamedPipe(pipe, &mut ov) != 0 {
                true
            } else {
                let err = GetLastError();
                if err == ERROR_PIPE_CONNECTED {
                    true
                } else if err == ERROR_IO_PENDING {
                    let handles = [conn_ev, stop_ev];
                    let wr = WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                    if wr == WAIT_OBJECT_0 {
                        let mut dummy: u32 = 0;
                        GetOverlappedResult(pipe, &ov, &mut dummy, 1) != 0
                    } else {
                        CancelIoEx(pipe, &ov);
                        let mut dummy: u32 = 0;
                        let _ = GetOverlappedResult(pipe, &ov, &mut dummy, 1);
                        false
                    }
                } else {
                    false
                }
            };
            CloseHandle(conn_ev);

            if connected && !SVC_STOP_FLAG.load(Ordering::Acquire) {
                let raw = pipe as usize;
                std::thread::spawn(move || handle_service_client_pipe(raw));
            } else {
                CloseHandle(pipe);
            }
        }

        SVC_STOP_EVENT.store(0, Ordering::Release);
        CloseHandle(stop_ev);
        report_svc_status(SERVICE_STOPPED, NO_ERROR, 0);
    }

    pub fn run_elevation_service() -> Result<()> {
        let mut name_w = to_wide_null(OsStr::new(SERVICE_NAME));
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .context("StartServiceCtrlDispatcherW failed");
        }
        Ok(())
    }

    pub fn install_elevation_service() -> Result<()> {
        // Hide any console window when launched via ShellExecuteExW("runas")
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_HIDE);
            }
            FreeConsole();
        }

        let self_exe = std::env::current_exe().context("resolving current rcore.exe path")?;
        let target_exe = service_install_exe_path();
        if let Some(parent) = target_exe.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(std::io::Error::last_os_error()).context("OpenSCManagerW");
        }

        let svc_name_w = to_wide_null(OsStr::new(SERVICE_NAME));
        let display_w = to_wide_null(OsStr::new(SERVICE_DISPLAY_NAME));
        let bin_cmd = format!(
            "\"{}\" --service-worker",
            target_exe.to_string_lossy()
        );
        let bin_cmd_w = to_wide_null(OsStr::new(&bin_cmd));

        // If service already exists, stop it first so we can safely update `rcore-service.exe`
        let existing = unsafe { OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if !existing.is_null() {
            let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            unsafe {
                ControlService(existing, SERVICE_CONTROL_STOP, &mut st);
            }
            for _ in 0..40 {
                let mut qst: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                if unsafe { QueryServiceStatus(existing, &mut qst) } != 0
                    && qst.dwCurrentState == SERVICE_STOPPED
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        // Copy current `rcore.exe` to `%ProgramData%\rcore\rcore-service.exe` so the user's
        // working `rcore.exe` is NEVER locked by the background service!
        if self_exe != target_exe {
            let mut copied = false;
            for _ in 0..10 {
                if std::fs::copy(&self_exe, &target_exe).is_ok() {
                    copied = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            if !copied {
                if !existing.is_null() {
                    unsafe { CloseServiceHandle(existing) };
                }
                unsafe { CloseServiceHandle(scm) };
                bail!("failed copying rcore.exe to '{}'", target_exe.display());
            }
        }

        let svc = if !existing.is_null() {
            unsafe {
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_cmd_w.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    display_w.as_ptr(),
                );
            }
            existing
        } else {
            let created = unsafe {
                CreateServiceW(
                    scm,
                    svc_name_w.as_ptr(),
                    display_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_cmd_w.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                )
            };
            if created.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { CloseServiceHandle(scm) };
                return Err(err).context("CreateServiceW");
            }
            created
        };

        let started = unsafe { StartServiceW(svc, 0, null()) };
        if started == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_SERVICE_ALREADY_RUNNING {
                unsafe {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                }
                return Err(std::io::Error::from_raw_os_error(err as i32))
                    .context("StartServiceW");
            }
        }

        // Wait up to 4s for SERVICE_RUNNING
        for _ in 0..40 {
            let mut qst: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            if unsafe { QueryServiceStatus(svc, &mut qst) } != 0
                && qst.dwCurrentState == SERVICE_RUNNING
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    enum ServiceCallOutcome {
        Started(u32),
        VersionMismatch,
        Unavailable,
    }

    fn call_elevation_service(req: &ServiceRunRequest) -> ServiceCallOutcome {
        let wide = to_wide_null(OsStr::new(SERVICE_PIPE_NAME));
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return ServiceCallOutcome::Unavailable;
        }
        let mut pipe_file = unsafe { File::from_raw_handle(h as _) };
        let Ok(payload) = serde_json::to_string(req) else {
            return ServiceCallOutcome::Unavailable;
        };
        if writeln!(pipe_file, "{payload}").is_err() || pipe_file.flush().is_err() {
            return ServiceCallOutcome::Unavailable;
        }
        let mut resp_line = String::new();
        let mut reader = BufReader::new(&mut pipe_file);
        if reader.read_line(&mut resp_line).is_err() {
            return ServiceCallOutcome::Unavailable;
        }
        match serde_json::from_str::<ServiceRunResponse>(resp_line.trim()) {
            Ok(r) if r.ok => ServiceCallOutcome::Started(r.pid),
            Ok(r) if r.error.as_deref() == Some("version_mismatch") => {
                ServiceCallOutcome::VersionMismatch
            }
            _ => ServiceCallOutcome::Unavailable,
        }
    }

    fn run_one_time_service_install_uac(exe: &PathBuf, reason: &str) -> Result<bool> {
        log_info!(
            "core/elevate",
            "{reason}: installing one-time Windows elevation service (UAC prompt shown once — future runs will not ask again)..."
        );
        let verb_w = to_wide_null(OsStr::new("runas"));
        let file_w = to_wide_null(exe.as_os_str());
        let params_w = to_wide_null(OsStr::new("--install-service"));

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.nShow = SW_HIDE;

        if unsafe { ShellExecuteExW(&mut sei) } == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                bail!("Windows UAC Administrator prompt was cancelled by user ({reason} requires Administrator privileges)");
            }
            return Ok(false);
        }
        if sei.hProcess.is_null() {
            return Ok(false);
        }
        unsafe {
            WaitForSingleObject(sei.hProcess, 15_000);
        }
        let mut code: u32 = 1;
        unsafe {
            GetExitCodeProcess(sei.hProcess, &mut code);
            CloseHandle(sei.hProcess);
        }
        Ok(code == 0)
    }

    fn spawn_log_relay_thread_with_done(pipe: HANDLE, done_ev: HANDLE) -> std::thread::JoinHandle<()> {
        let pipe_raw = pipe as usize;
        let done_raw = done_ev as usize;
        std::thread::spawn(move || {
            let pipe = pipe_raw as HANDLE;
            let done_ev = done_raw as HANDLE;
            let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
            let mut buf = [0u8; 4096];
            if !ev.is_null() {
                loop {
                    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                    ov.hEvent = ev;
                    let mut n: u32 = 0;
                    let ok = unsafe {
                        ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut ov)
                    };
                    let bytes = if ok != 0 {
                        n as usize
                    } else {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_IO_PENDING {
                            let res = unsafe { GetOverlappedResult(pipe, &ov, &mut n, 1) };
                            if res != 0 {
                                n as usize
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    };
                    if bytes == 0 {
                        break;
                    }
                    let mut stderr = io::stderr().lock();
                    let _ = stderr.write_all(&buf[..bytes]);
                    let _ = stderr.flush();
                }
                unsafe { CloseHandle(ev) };
            }
            unsafe {
                CloseHandle(pipe);
                if !done_ev.is_null() {
                    SetEvent(done_ev);
                }
            }
        })
    }

    fn run_via_elevation_service(
        raw_args: &[String],
        has_color: bool,
        reason: &str,
        exe: &PathBuf,
    ) -> Result<Option<i32>> {
        let pid = std::process::id();
        let nonce: u64 = rand::random();
        let log_pipe_name = format!(r"\\.\pipe\rcore-log-{pid}-{nonce:016x}");
        let ctl_pipe_name = format!(r"\\.\pipe\rcore-ctl-{pid}-{nonce:016x}");

        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let sa = make_local_pipe_sa(&mut sd);

        let log_pipe = create_overlapped_pipe(&log_pipe_name, PIPE_ACCESS_INBOUND, 0, 65536, &sa)?;
        let ctl_pipe =
            match create_overlapped_pipe(&ctl_pipe_name, PIPE_ACCESS_OUTBOUND, 4096, 0, &sa) {
                Ok(h) => h,
                Err(e) => {
                    unsafe { CloseHandle(log_pipe) };
                    return Err(e);
                }
            };

        let log_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let ctl_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if log_ev.is_null() || ctl_ev.is_null() {
            unsafe {
                if !log_ev.is_null() {
                    CloseHandle(log_ev);
                }
                if !ctl_ev.is_null() {
                    CloseHandle(ctl_ev);
                }
                CloseHandle(log_pipe);
                CloseHandle(ctl_pipe);
            }
            return Ok(None);
        }

        let mut log_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        log_ov.hEvent = log_ev;
        let mut ctl_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ctl_ov.hEvent = ctl_ev;

        let log_already = match start_connect(log_pipe, &mut log_ov) {
            Ok(b) => b,
            Err(_) => {
                unsafe {
                    CloseHandle(log_ev);
                    CloseHandle(ctl_ev);
                    CloseHandle(log_pipe);
                    CloseHandle(ctl_pipe);
                }
                return Ok(None);
            }
        };
        let ctl_already = match start_connect(ctl_pipe, &mut ctl_ov) {
            Ok(b) => b,
            Err(_) => {
                unsafe {
                    CancelIoEx(log_pipe, &log_ov);
                    let mut d: u32 = 0;
                    let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
                    CloseHandle(log_ev);
                    CloseHandle(ctl_ev);
                    CloseHandle(log_pipe);
                    CloseHandle(ctl_pipe);
                }
                return Ok(None);
            }
        };

        let req = ServiceRunRequest {
            caller_size: current_exe_size(),
            args: raw_args.to_vec(),
            cwd: std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().to_string()),
            log_pipe: log_pipe_name,
            ctl_pipe: ctl_pipe_name,
            color: has_color,
        };

        let mut outcome = call_elevation_service(&req);
        if matches!(
            outcome,
            ServiceCallOutcome::Unavailable | ServiceCallOutcome::VersionMismatch
        ) {
            if matches!(outcome, ServiceCallOutcome::VersionMismatch) {
                log_info!(
                    "core/elevate",
                    "detected updated rcore.exe — refreshing Windows elevation service once..."
                );
            }
            if run_one_time_service_install_uac(exe, reason)? {
                // Retry connecting to the newly started service pipe (up to 3s)
                for _ in 0..30 {
                    outcome = call_elevation_service(&req);
                    if matches!(outcome, ServiceCallOutcome::Started(_)) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }

        let worker_pid = match outcome {
            ServiceCallOutcome::Started(wpid) => wpid,
            _ => {
                unsafe {
                    CancelIoEx(log_pipe, &log_ov);
                    CancelIoEx(ctl_pipe, &ctl_ov);
                    let mut d: u32 = 0;
                    let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
                    let _ = GetOverlappedResult(ctl_pipe, &ctl_ov, &mut d, 1);
                    CloseHandle(log_ev);
                    CloseHandle(ctl_ev);
                    CloseHandle(log_pipe);
                    CloseHandle(ctl_pipe);
                }
                return Ok(None);
            }
        };

        if worker_pid != 0 {
            log_debug!("core/elevate", "elevated worker ready (pid={worker_pid})");
        }

        // Wait for worker to connect to log_pipe and ctl_pipe
        let log_connected = if log_already {
            true
        } else if unsafe { WaitForSingleObject(log_ev, 15_000) } == WAIT_OBJECT_0 {
            let mut d: u32 = 0;
            unsafe { GetOverlappedResult(log_pipe, &log_ov, &mut d, 1) != 0 }
        } else {
            unsafe {
                CancelIoEx(log_pipe, &log_ov);
                let mut d: u32 = 0;
                let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
            }
            false
        };
        unsafe { CloseHandle(log_ev) };

        let worker_done_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let log_thread = if log_connected {
            Some(spawn_log_relay_thread_with_done(log_pipe, worker_done_ev))
        } else {
            unsafe {
                CloseHandle(log_pipe);
                if !worker_done_ev.is_null() {
                    SetEvent(worker_done_ev);
                }
            }
            None
        };

        let ctl_connected = if ctl_already {
            true
        } else if unsafe { WaitForSingleObject(ctl_ev, 8_000) } == WAIT_OBJECT_0 {
            let mut d: u32 = 0;
            unsafe { GetOverlappedResult(ctl_pipe, &ctl_ov, &mut d, 1) != 0 }
        } else {
            unsafe {
                CancelIoEx(ctl_pipe, &ctl_ov);
                let mut d: u32 = 0;
                let _ = GetOverlappedResult(ctl_pipe, &ctl_ov, &mut d, 1);
            }
            false
        };
        unsafe { CloseHandle(ctl_ev) };
        let mut ctl_handle_open = if ctl_connected {
            true
        } else {
            unsafe { CloseHandle(ctl_pipe) };
            false
        };

        let stop_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let mut ctrl_handler_installed = false;
        if !stop_ev.is_null() {
            STOP_EVENT_HANDLE.store(stop_ev as usize, Ordering::Release);
            ctrl_handler_installed =
                unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) != 0 };

            let stdin_h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if !stdin_h.is_null()
                && stdin_h != INVALID_HANDLE_VALUE
                && unsafe { GetFileType(stdin_h) == FILE_TYPE_PIPE }
            {
                let _ = std::thread::Builder::new()
                    .name("rcore-stdin-watch".into())
                    .spawn(move || {
                        let mut stdin = io::stdin();
                        let mut buf = [0u8; 64];
                        loop {
                            match stdin.read(&mut buf) {
                                Ok(0) | Err(_) => {
                                    let h = STOP_EVENT_HANDLE.load(Ordering::Acquire);
                                    if h != 0 {
                                        unsafe { SetEvent(h as HANDLE) };
                                    }
                                    break;
                                }
                                Ok(_) => {}
                            }
                        }
                    });
            }
        }

        if !stop_ev.is_null() && !worker_done_ev.is_null() {
            let handles = [worker_done_ev, stop_ev];
            let wr = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wr == WAIT_OBJECT_0 + 1 {
                if ctl_handle_open {
                    send_stop_overlapped(ctl_pipe);
                    unsafe { CloseHandle(ctl_pipe) };
                    ctl_handle_open = false;
                }
                unsafe {
                    WaitForSingleObject(worker_done_ev, 6_000);
                }
            }
        }

        if ctrl_handler_installed {
            unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 0) };
        }
        STOP_EVENT_HANDLE.store(0, Ordering::Release);
        if !stop_ev.is_null() {
            unsafe { CloseHandle(stop_ev) };
        }
        if !worker_done_ev.is_null() {
            unsafe { CloseHandle(worker_done_ev) };
        }
        if ctl_handle_open {
            unsafe { CloseHandle(ctl_pipe) };
        }
        if let Some(t) = log_thread {
            let _ = t.join();
        }
        Ok(Some(0))
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
        let h = STOP_EVENT_HANDLE.load(Ordering::Acquire);
        if h != 0 {
            SetEvent(h as HANDLE);
        }
        1
    }

    fn open_pipe_with_retry(pipe_name: &str, access: u32) -> Option<File> {
        let wide = to_wide_null(OsStr::new(pipe_name));
        for _ in 0..40 {
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    access,
                    0,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                return Some(unsafe { File::from_raw_handle(h as _) });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    pub fn attach_elevated_session(log_pipe: &str, ctl_pipe: Option<&str>, force_color: bool) {
        // Hide and detach any console immediately so no second cmd window ever remains open.
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_HIDE);
            }
            FreeConsole();
        }

        if let Some(log_file) = open_pipe_with_retry(log_pipe, GENERIC_WRITE) {
            crate::log::set_pipe_sink(log_file, force_color);
        }

        if let Some(cp) = ctl_pipe {
            if let Some(mut ctl_file) = open_pipe_with_retry(cp, GENERIC_READ) {
                let _ = std::thread::Builder::new()
                    .name("rcore-elev-ctl".into())
                    .spawn(move || {
                        let mut buf = [0u8; 64];
                        loop {
                            match ctl_file.read(&mut buf) {
                                Ok(0) | Err(_) => {
                                    trigger_elevated_shutdown();
                                    break;
                                }
                                Ok(n) => {
                                    if buf[..n].windows(4).any(|w| w == b"STOP") {
                                        trigger_elevated_shutdown();
                                        break;
                                    }
                                }
                            }
                        }
                    });
            }
        }

        log_debug!(
            "core/elevate",
            "elevated worker ready (pid={})",
            std::process::id()
        );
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

    fn create_overlapped_pipe(
        name: &str,
        open_mode: u32,
        out_buf: u32,
        in_buf: u32,
        sa: &SECURITY_ATTRIBUTES,
    ) -> Result<HANDLE> {
        let wide = to_wide_null(OsStr::new(name));
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                out_buf,
                in_buf,
                0,
                sa,
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("CreateNamedPipeW({name})"));
        }
        Ok(h)
    }

    fn start_connect(pipe: HANDLE, ov: &mut OVERLAPPED) -> Result<bool> {
        let ok = unsafe { ConnectNamedPipe(pipe, ov) };
        if ok != 0 {
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return Ok(true);
        }
        if err == ERROR_IO_PENDING {
            return Ok(false);
        }
        Err(std::io::Error::from_raw_os_error(err as i32)).context("ConnectNamedPipe")
    }

    fn wait_connect(
        pipe: HANDLE,
        ov: &OVERLAPPED,
        already_connected: bool,
        h_process: HANDLE,
        timeout_ms: u32,
    ) -> bool {
        if already_connected {
            return true;
        }
        let handles = [ov.hEvent, h_process];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 1) };
            ok != 0
        } else {
            unsafe {
                CancelIoEx(pipe, ov);
                let mut transferred: u32 = 0;
                let _ = GetOverlappedResult(pipe, ov, &mut transferred, 1);
            }
            false
        }
    }

    fn send_stop_overlapped(pipe: HANDLE) {
        unsafe {
            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                return;
            }
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = ev;
            let msg = b"STOP\n";
            let mut written: u32 = 0;
            let ok = WriteFile(pipe, msg.as_ptr(), msg.len() as u32, &mut written, &mut ov);
            if ok == 0 && GetLastError() == ERROR_IO_PENDING {
                if WaitForSingleObject(ev, 1000) != WAIT_OBJECT_0 {
                    CancelIoEx(pipe, &ov);
                }
                let _ = GetOverlappedResult(pipe, &ov, &mut written, 1);
            }
            CloseHandle(ev);
        }
    }

    fn spawn_log_relay_thread(pipe: HANDLE) -> std::thread::JoinHandle<()> {
        let pipe_raw = pipe as usize;
        std::thread::spawn(move || {
            let pipe = pipe_raw as HANDLE;
            let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
            let mut buf = [0u8; 4096];
            if !ev.is_null() {
                loop {
                    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                    ov.hEvent = ev;
                    let mut n: u32 = 0;
                    let ok = unsafe {
                        ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut ov)
                    };
                    let bytes = if ok != 0 {
                        n as usize
                    } else {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_IO_PENDING {
                            let res = unsafe { GetOverlappedResult(pipe, &ov, &mut n, 1) };
                            if res != 0 {
                                n as usize
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    };
                    if bytes == 0 {
                        break;
                    }
                    let mut stderr = io::stderr().lock();
                    let _ = stderr.write_all(&buf[..bytes]);
                    let _ = stderr.flush();
                }
                unsafe { CloseHandle(ev) };
            }
            unsafe { CloseHandle(pipe) };
        })
    }

    pub fn ensure_privileges(
        _needs_tun: bool,
        _needs_geoshield: bool,
        reason: &str,
    ) -> Result<Option<i32>> {
        if is_admin() {
            return Ok(None);
        }
        let raw_args: Vec<String> = std::env::args().skip(1).collect();
        if std::env::var_os("RCORE_ELEVATED").is_some()
            || raw_args.iter().any(|a| a == "--elevate-log-pipe")
        {
            bail!("{reason} requires Windows Administrator privileges, but elevation did not succeed");
        }

        let exe = std::env::current_exe().context("resolving current rcore.exe path")?;
        let has_no_color = raw_args.iter().any(|a| a == "--no-color");
        let use_color = !has_no_color && crate::log::stderr_is_tty();

        // Preferred path: one-time UAC Windows Service (`RcoreElevationService`),
        // so Windows only asks for Administrator ONCE on first run (just like Linux setcap!).
        if let Some(code) = run_via_elevation_service(&raw_args, use_color, reason, &exe)? {
            return Ok(Some(code));
        }
        log_warn!(
            "core/elevate",
            "Windows elevation service unavailable — falling back to single-run UAC prompt"
        );

        let pid = std::process::id();
        let nonce: u64 = rand::random();
        let log_pipe_name = format!(r"\\.\pipe\rcore-log-{pid}-{nonce:016x}");
        let ctl_pipe_name = format!(r"\\.\pipe\rcore-ctl-{pid}-{nonce:016x}");

        // Null-DACL security descriptor ensures even a different Administrator account
        // chosen in the UAC prompt can connect to our single-instance random-named pipes.
        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let sd_ok = unsafe {
            InitializeSecurityDescriptor(&mut sd as *mut _ as PSECURITY_DESCRIPTOR, 1) != 0
                && SetSecurityDescriptorDacl(
                    &mut sd as *mut _ as PSECURITY_DESCRIPTOR,
                    1,
                    null(),
                    0,
                ) != 0
        };
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok {
                &mut sd as *mut _ as *mut _
            } else {
                null_mut()
            },
            bInheritHandle: 0,
        };

        let log_pipe = create_overlapped_pipe(&log_pipe_name, PIPE_ACCESS_INBOUND, 0, 65536, &sa)?;
        let ctl_pipe =
            match create_overlapped_pipe(&ctl_pipe_name, PIPE_ACCESS_OUTBOUND, 4096, 0, &sa) {
                Ok(h) => h,
                Err(e) => {
                    unsafe { CloseHandle(log_pipe) };
                    return Err(e);
                }
            };

        let log_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let ctl_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if log_ev.is_null() || ctl_ev.is_null() {
            unsafe {
                if !log_ev.is_null() {
                    CloseHandle(log_ev);
                }
                if !ctl_ev.is_null() {
                    CloseHandle(ctl_ev);
                }
                CloseHandle(log_pipe);
                CloseHandle(ctl_pipe);
            }
            bail!("CreateEventW failed while preparing elevated TUN pipe relay");
        }

        let mut log_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        log_ov.hEvent = log_ev;
        let mut ctl_ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ctl_ov.hEvent = ctl_ev;

        let log_already = match start_connect(log_pipe, &mut log_ov) {
            Ok(b) => b,
            Err(e) => {
                unsafe {
                    CloseHandle(log_ev);
                    CloseHandle(ctl_ev);
                    CloseHandle(log_pipe);
                    CloseHandle(ctl_pipe);
                }
                return Err(e);
            }
        };
        let ctl_already = match start_connect(ctl_pipe, &mut ctl_ov) {
            Ok(b) => b,
            Err(e) => {
                unsafe {
                    CancelIoEx(log_pipe, &log_ov);
                    let mut d: u32 = 0;
                    let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
                    CloseHandle(log_ev);
                    CloseHandle(ctl_ev);
                    CloseHandle(log_pipe);
                    CloseHandle(ctl_pipe);
                }
                return Err(e);
            }
        };

        let has_no_color = raw_args.iter().any(|a| a == "--no-color");
        let mut forwarded_args = raw_args;
        forwarded_args.push("--elevate-log-pipe".into());
        forwarded_args.push(log_pipe_name);
        forwarded_args.push("--elevate-ctl-pipe".into());
        forwarded_args.push(ctl_pipe_name);
        if !has_no_color && crate::log::stderr_is_tty() {
            forwarded_args.push("--elevate-color".into());
        }

        let params: String = forwarded_args
            .iter()
            .map(|a| quote_win_arg(a))
            .collect::<Vec<_>>()
            .join(" ");

        log_info!(
            "core/elevate",
            "{reason} requires Administrator privileges — requesting Windows UAC elevation..."
        );

        let verb_w = to_wide_null(OsStr::new("runas"));
        let file_w = to_wide_null(exe.as_os_str());
        let params_w = to_wide_null(OsStr::new(&params));
        let cwd_w = std::env::current_dir()
            .ok()
            .map(|p| to_wide_null(p.as_os_str()));

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = if params.is_empty() {
            null()
        } else {
            params_w.as_ptr()
        };
        sei.lpDirectory = cwd_w.as_ref().map_or(null(), |v| v.as_ptr());
        // SW_HIDE prevents Windows from opening a separate cmd window for BOTH CLI & GUI!
        sei.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                CancelIoEx(log_pipe, &log_ov);
                CancelIoEx(ctl_pipe, &ctl_ov);
                let mut d: u32 = 0;
                let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
                let _ = GetOverlappedResult(ctl_pipe, &ctl_ov, &mut d, 1);
                CloseHandle(log_ev);
                CloseHandle(ctl_ev);
                CloseHandle(log_pipe);
                CloseHandle(ctl_pipe);
            }
            if err == ERROR_CANCELLED {
                bail!("Windows UAC Administrator prompt was cancelled by user ({reason} requires Administrator privileges)");
            }
            return Err(std::io::Error::from_raw_os_error(err as i32))
                .context("ShellExecuteExW(runas) failed to request Administrator privileges");
        }

        let h_process = sei.hProcess;
        if h_process.is_null() {
            unsafe {
                CancelIoEx(log_pipe, &log_ov);
                CancelIoEx(ctl_pipe, &ctl_ov);
                let mut d: u32 = 0;
                let _ = GetOverlappedResult(log_pipe, &log_ov, &mut d, 1);
                let _ = GetOverlappedResult(ctl_pipe, &ctl_ov, &mut d, 1);
                CloseHandle(log_ev);
                CloseHandle(ctl_ev);
                CloseHandle(log_pipe);
                CloseHandle(ctl_pipe);
            }
            return Ok(Some(0));
        }

        let child_pid = unsafe { GetProcessId(h_process) };
        if child_pid != 0 {
            log_debug!("core/elevate", "elevated worker ready (pid={child_pid})");
        }

        let log_connected = wait_connect(log_pipe, &log_ov, log_already, h_process, 30_000);
        unsafe { CloseHandle(log_ev) };
        let log_thread = if log_connected {
            Some(spawn_log_relay_thread(log_pipe))
        } else {
            unsafe { CloseHandle(log_pipe) };
            None
        };

        let ctl_connected = wait_connect(ctl_pipe, &ctl_ov, ctl_already, h_process, 10_000);
        unsafe { CloseHandle(ctl_ev) };
        let mut ctl_handle_open = if ctl_connected {
            true
        } else {
            unsafe { CloseHandle(ctl_pipe) };
            false
        };

        let stop_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let mut ctrl_handler_installed = false;
        if !stop_ev.is_null() {
            STOP_EVENT_HANDLE.store(stop_ev as usize, Ordering::Release);
            ctrl_handler_installed =
                unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) != 0 };

            // When spawned by `rcore-gui` (piped stdin), closing stdin signals clean TUN stop.
            let stdin_h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if !stdin_h.is_null()
                && stdin_h != INVALID_HANDLE_VALUE
                && unsafe { GetFileType(stdin_h) == FILE_TYPE_PIPE }
            {
                let _ = std::thread::Builder::new()
                    .name("rcore-stdin-watch".into())
                    .spawn(move || {
                        let mut stdin = io::stdin();
                        let mut buf = [0u8; 64];
                        loop {
                            match stdin.read(&mut buf) {
                                Ok(0) | Err(_) => {
                                    let h = STOP_EVENT_HANDLE.load(Ordering::Acquire);
                                    if h != 0 {
                                        unsafe { SetEvent(h as HANDLE) };
                                    }
                                    break;
                                }
                                Ok(_) => {}
                            }
                        }
                    });
            }
        }

        let mut child_exited = false;
        if !stop_ev.is_null() {
            let wait_handles = [h_process, stop_ev];
            let wait_res =
                unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE) };
            if wait_res == WAIT_OBJECT_0 {
                child_exited = true;
            } else if wait_res == WAIT_OBJECT_0 + 1 {
                if ctl_handle_open {
                    send_stop_overlapped(ctl_pipe);
                    unsafe { CloseHandle(ctl_pipe) };
                    ctl_handle_open = false;
                }
                child_exited =
                    unsafe { WaitForSingleObject(h_process, 6_000) == WAIT_OBJECT_0 };
            }
        } else {
            unsafe {
                WaitForSingleObject(h_process, INFINITE);
            }
            child_exited = true;
        }

        if ctrl_handler_installed {
            unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 0) };
        }
        STOP_EVENT_HANDLE.store(0, Ordering::Release);
        if !stop_ev.is_null() {
            unsafe { CloseHandle(stop_ev) };
        }
        if ctl_handle_open {
            unsafe { CloseHandle(ctl_pipe) };
        }

        if child_exited {
            if let Some(t) = log_thread {
                let _ = t.join();
            }
        }

        let mut exit_code: u32 = 0;
        unsafe {
            GetExitCodeProcess(h_process, &mut exit_code);
            CloseHandle(h_process);
        }
        Ok(Some(exit_code as i32))
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::OsString;
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use anyhow::{bail, Context, Result};

    use crate::log_info;

    pub fn attach_elevated_session(_log_pipe: &str, _ctl_pipe: Option<&str>, _force_color: bool) {}
    pub fn install_elevation_service() -> Result<()> {
        Ok(())
    }
    pub fn run_elevation_service() -> Result<()> {
        Ok(())
    }

    fn run_via_sudo(exe: &PathBuf, args: &[OsString]) -> Result<Option<i32>> {
        let mut cmd = Command::new("/usr/bin/sudo");
        cmd.arg("env").arg("RCORE_ELEVATED=1");
        for key in ["RCORE_LINK", "RCORE_LOG"] {
            if let Ok(val) = std::env::var(key) {
                cmd.arg(format!("{key}={val}"));
            }
        }
        cmd.arg(exe)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = cmd.status().context("executing sudo for macOS elevation")?;
        Ok(Some(status.code().unwrap_or(1)))
    }

    pub fn ensure_privileges(
        _needs_tun: bool,
        _needs_geoshield: bool,
        reason: &str,
    ) -> Result<Option<i32>> {
        if unsafe { libc::geteuid() } == 0 {
            return Ok(None);
        }
        if std::env::var_os("RCORE_ELEVATED").is_some() {
            bail!("{reason} requires root privileges on macOS, but elevation did not yield UID 0");
        }

        let exe = std::env::current_exe().context("resolving current rcore executable path")?;
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let has_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };

        let cached = Command::new("/usr/bin/sudo")
            .arg("-n")
            .arg("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if cached {
            log_info!(
                "core/elevate",
                "{reason} requires root privileges on macOS — elevating via sudo"
            );
            return run_via_sudo(&exe, &args);
        }

        if !has_tty {
            bail!(
                "{reason} requires root privileges on macOS (run with `sudo {} ...`, or grant setuid once via `sudo chown root:wheel {} && sudo chmod 4755 {}`)",
                exe.display(),
                exe.display(),
                exe.display()
            );
        }

        log_info!(
            "core/elevate",
            "{reason} requires root privileges on macOS — prompting sudo password..."
        );
        let v_status = Command::new("/usr/bin/sudo")
            .arg("-v")
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status();
        match v_status {
            Ok(st) if st.success() => run_via_sudo(&exe, &args),
            Ok(st) if st.signal() == Some(libc::SIGINT) || st.code() == Some(130) => Ok(Some(130)),
            _ => bail!("{reason} requires administrator/root privileges on macOS (sudo authentication failed)"),
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use anyhow::Result;

    pub fn attach_elevated_session(_log_pipe: &str, _ctl_pipe: Option<&str>, _force_color: bool) {}
    pub fn install_elevation_service() -> Result<()> {
        Ok(())
    }
    pub fn run_elevation_service() -> Result<()> {
        Ok(())
    }

    pub fn ensure_privileges(
        _needs_tun: bool,
        _needs_geoshield: bool,
        _reason: &str,
    ) -> Result<Option<i32>> {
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

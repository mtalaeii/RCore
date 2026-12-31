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
    use std::io::{self, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use anyhow::{bail, Context, Result};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorDacl,
        TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileType, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_TYPE_PIPE,
        OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::Console::{
        FreeConsole, GetConsoleWindow, GetStdHandle, SetConsoleCtrlHandler, STD_INPUT_HANDLE,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcessToken,
        SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    use crate::{log_debug, log_info};

    static STOP_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);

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

#[cfg(all(not(target_os = "linux"), not(windows)))]
mod platform {
    use anyhow::Result;

    pub fn attach_elevated_session(_log_pipe: &str, _ctl_pipe: Option<&str>, _force_color: bool) {}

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

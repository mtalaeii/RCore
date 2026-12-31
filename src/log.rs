//! 100% pure-Rust structured debug logger with standard log levels
//! (`trace`, `debug`, `info`, `warn`, `error`, `fatal`, `off`), ANSI colors,
//! JSON output mode, optional log file sink, and multi-line exact error-chain
//! diagnostics with hints.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum LogLevel {
    Off = 0,
    Fatal = 1,
    Error = 2,
    Warn = 3,
    Info = 4,
    Debug = 5,
    Trace = 6,
}

impl Default for LogLevel {
    fn default() -> Self {
        Self::Info
    }
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "fatal" => Ok(Self::Fatal),
            "error" | "err" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" | "dbg" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => bail!(
                "invalid log level '{other}' (expected: trace, debug, info, warn, error, fatal, off)"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Fatal => "FATAL",
            Self::Error => "ERROR",
            Self::Warn => "WARN ",
            Self::Info => "INFO ",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }

    pub fn as_json_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Fatal => "fatal",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    fn ansi_color(self) -> &'static str {
        match self {
            Self::Fatal => "\x1b[1;37;41m", // bold white on red
            Self::Error => "\x1b[1;31m",    // bold red
            Self::Warn => "\x1b[1;33m",     // bold yellow
            Self::Info => "\x1b[1;32m",     // bold green
            Self::Debug => "\x1b[1;36m",    // bold cyan
            Self::Trace => "\x1b[90m",      // dim gray
            Self::Off => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "pretty" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => bail!("invalid log format '{other}' (expected: text, json)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub level: LogLevel,
    #[serde(default)]
    pub format: LogFormat,
    #[serde(default = "default_true")]
    pub timestamp: bool,
    #[serde(default = "default_true")]
    pub color: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Text,
            timestamp: true,
            color: true,
            output: None,
        }
    }
}

struct LoggerState {
    format: LogFormat,
    timestamp: bool,
    color: bool,
    force_color: bool,
    file: Option<File>,
    pipe_sink: Option<File>,
}

static MAX_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);
static STATE: OnceLock<Mutex<LoggerState>> = OnceLock::new();

fn state() -> &'static Mutex<LoggerState> {
    STATE.get_or_init(|| {
        Mutex::new(LoggerState {
            format: LogFormat::Text,
            timestamp: true,
            color: is_stderr_tty(),
            force_color: false,
            file: None,
            pipe_sink: None,
        })
    })
}

/// Returns `true` if stderr is currently attached to an interactive terminal/console.
#[allow(dead_code)]
pub fn stderr_is_tty() -> bool {
    is_stderr_tty()
}

/// Redirect primary log output from stderr to an elevated-session pipe handle (Windows hidden UAC relay).
#[allow(dead_code)]
pub fn set_pipe_sink(pipe: File, force_color: bool) {
    let mut g = state().lock().unwrap();
    g.pipe_sink = Some(pipe);
    g.force_color = force_color;
    g.color = force_color;
}

fn is_stderr_tty() -> bool {
    #[cfg(unix)]
    unsafe {
        libc::isatty(libc::STDERR_FILENO) == 1
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            STD_ERROR_HANDLE,
        };
        let h = GetStdHandle(STD_ERROR_HANDLE);
        if h.is_null() {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Initialize (or reconfigure) the global logger.
pub fn init(cfg: &LogConfig) -> Result<()> {
    let file = match &cfg.output {
        Some(path) if !path.trim().is_empty() => {
            let p = Path::new(path);
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("creating parent directory for log file '{}'", p.display())
                    })?;
                }
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .with_context(|| format!("opening log file '{}'", p.display()))?;
            Some(f)
        }
        _ => None,
    };

    MAX_LEVEL.store(cfg.level as u8, Ordering::Relaxed);
    let mut g = state().lock().unwrap();
    g.format = cfg.format;
    g.timestamp = cfg.timestamp;
    g.color = cfg.color && (g.force_color || is_stderr_tty());
    g.file = file;
    Ok(())
}

#[inline]
pub fn enabled(level: LogLevel) -> bool {
    let max = MAX_LEVEL.load(Ordering::Relaxed);
    level != LogLevel::Off && (level as u8) <= max
}

/// Format UTC wall-clock timestamp `HH:MM:SS.mmm` using pure Rust (zero external chrono crate).
fn utc_hms_ms() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let ms = dur.subsec_millis();
    let secs_of_day = total_secs % 86_400;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

/// Format an `anyhow::Error` with its full causal chain (every `.context(...)` + root OS error).
pub fn format_error_chain(err: &anyhow::Error) -> String {
    let causes: Vec<String> = err.chain().map(|c| c.to_string()).collect();
    if causes.len() <= 1 {
        return causes.into_iter().next().unwrap_or_default();
    }
    let mut out = causes[0].clone();
    for (idx, cause) in causes[1..].iter().enumerate() {
        let branch = if idx + 1 == causes.len() - 1 {
            "└─ root"
        } else {
            "├─ caused by"
        };
        out.push_str(&format!("\n  {branch}: {cause}"));
    }
    out
}

/// Format an OS error with its symbolic Linux errno or Windows Win32/WinSock name.
#[allow(dead_code)]
pub fn describe_os_error(errno: i32) -> String {
    #[cfg(unix)]
    let sym = match errno {
        libc::EPERM => "EPERM (operation not permitted — needs sudo or CAP_NET_ADMIN/CAP_NET_RAW)",
        libc::ENOENT => "ENOENT (file, route, or kernel device not found)",
        libc::ESRCH => "ESRCH (no such route/process)",
        libc::EACCES => "EACCES (permission denied)",
        libc::EBUSY => "EBUSY (device or resource already in use)",
        libc::EEXIST => "EEXIST (entry already exists)",
        libc::ENODEV => "ENODEV (network interface or kernel module missing)",
        libc::EINVAL => "EINVAL (invalid argument or kernel rejected parameter)",
        libc::ENETDOWN => "ENETDOWN (network interface is down)",
        libc::ENETUNREACH => "ENETUNREACH (no route to network — check Wi-Fi/Ethernet gateway)",
        libc::EHOSTUNREACH => "EHOSTUNREACH (host unreachable on local network)",
        libc::EADDRINUSE => "EADDRINUSE (port already in use by another process)",
        libc::EADDRNOTAVAIL => "EADDRNOTAVAIL (cannot assign requested local address)",
        libc::ECONNREFUSED => "ECONNREFUSED (remote port refused connection)",
        libc::ECONNRESET => "ECONNRESET (connection reset by peer)",
        libc::ETIMEDOUT => "ETIMEDOUT (connection timed out)",
        _ => "OS error",
    };
    #[cfg(windows)]
    let sym = match errno {
        5 => "ERROR_ACCESS_DENIED (needs Administrator privileges)",
        126 => "ERROR_MOD_NOT_FOUND (required DLL missing — check wintun.dll)",
        1223 => "ERROR_CANCELLED (UAC prompt cancelled by user)",
        10013 => "WSAEACCES (socket permission denied)",
        10048 => "WSAEADDRINUSE (port already in use by another process)",
        10049 => "WSAEADDRNOTAVAIL (cannot assign requested local address)",
        10050 => "WSAENETDOWN (network interface is down)",
        10051 => "WSAENETUNREACH (no route to network — check Wi-Fi/Ethernet gateway)",
        10054 => "WSAECONNRESET (connection reset by peer)",
        10060 => "WSAETIMEDOUT (connection timed out)",
        10061 => "WSAECONNREFUSED (remote port refused connection)",
        10065 => "WSAEHOSTUNREACH (host unreachable on local network)",
        _ => "Win32/WinSock error",
    };
    #[cfg(not(any(unix, windows)))]
    let sym = "OS error";

    let io_msg = io::Error::from_raw_os_error(errno);
    format!("{sym} [errno={errno}: {io_msg}]")
}

/// Rich diagnostic event with explicit cause, impact, and actionable fix hint.
pub struct Diagnostic<'a> {
    pub summary: &'a str,
    pub cause: Option<String>,
    pub detail: Option<String>,
    pub hint: Option<&'a str>,
}

pub fn emit_diagnostic(level: LogLevel, comp: &str, diag: Diagnostic<'_>) {
    if !enabled(level) {
        return;
    }
    let mut msg = diag.summary.to_string();
    let mut parts: Vec<(&str, String)> = Vec::new();
    if let Some(c) = diag.cause {
        parts.push(("cause ", c));
    }
    if let Some(d) = diag.detail {
        parts.push(("detail", d));
    }
    if let Some(h) = diag.hint {
        parts.push(("hint  ", h.to_string()));
    }
    for (idx, (k, v)) in parts.iter().enumerate() {
        let branch = if idx + 1 == parts.len() { "└─" } else { "├─" };
        msg.push_str(&format!("\n  {branch} {k}: {v}"));
    }
    emit(level, comp, format_args!("{msg}"));
}

pub fn emit(level: LogLevel, comp: &str, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let msg = fmt::format(args);
    let ts = utc_hms_ms();

    let mut g = state().lock().unwrap();
    let line = match g.format {
        LogFormat::Json => {
            let obj = serde_json::json!({
                "ts": ts,
                "level": level.as_json_str(),
                "component": comp,
                "message": msg,
            });
            format!("{obj}\n")
        }
        LogFormat::Text => {
            let ts_part = if g.timestamp {
                format!("{ts} ")
            } else {
                String::new()
            };
            if g.color {
                format!(
                    "\x1b[90m{ts_part}\x1b[0m{}[{}]\x1b[0m \x1b[1;34m[{comp}]\x1b[0m {msg}\n",
                    level.ansi_color(),
                    level.as_str()
                )
            } else {
                format!("{ts_part}[{}] [{comp}] {msg}\n", level.as_str())
            }
        }
    };

    let (fmt, show_ts) = (g.format, g.timestamp);
    // Always write clean plain (non-ANSI) lines to file sink if configured.
    if let Some(ref mut f) = g.file {
        let plain = match fmt {
            LogFormat::Json => line.clone(),
            LogFormat::Text => {
                let ts_part = if show_ts {
                    format!("{ts} ")
                } else {
                    String::new()
                };
                format!("{ts_part}[{}] [{comp}] {msg}\n", level.as_str())
            }
        };
        let _ = f.write_all(plain.as_bytes());
    }

    if let Some(ref mut p) = g.pipe_sink {
        let _ = p.write_all(line.as_bytes());
        let _ = p.flush();
    } else {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
    }
}

#[macro_export]
macro_rules! log_trace {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Trace) {
            $crate::log::emit($crate::log::LogLevel::Trace, $comp, format_args!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_debug {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Debug) {
            $crate::log::emit($crate::log::LogLevel::Debug, $comp, format_args!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_info {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Info) {
            $crate::log::emit($crate::log::LogLevel::Info, $comp, format_args!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_warn {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Warn) {
            $crate::log::emit($crate::log::LogLevel::Warn, $comp, format_args!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_error {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Error) {
            $crate::log::emit($crate::log::LogLevel::Error, $comp, format_args!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_fatal {
    ($comp:expr, $($arg:tt)+) => {
        if $crate::log::enabled($crate::log::LogLevel::Fatal) {
            $crate::log::emit($crate::log::LogLevel::Fatal, $comp, format_args!($($arg)+));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_standard_levels() {
        assert_eq!(LogLevel::parse("trace").unwrap(), LogLevel::Trace);
        assert_eq!(LogLevel::parse("DEBUG").unwrap(), LogLevel::Debug);
        assert_eq!(LogLevel::parse("info").unwrap(), LogLevel::Info);
        assert_eq!(LogLevel::parse("warn").unwrap(), LogLevel::Warn);
        assert_eq!(LogLevel::parse("error").unwrap(), LogLevel::Error);
        assert_eq!(LogLevel::parse("fatal").unwrap(), LogLevel::Fatal);
        assert_eq!(LogLevel::parse("off").unwrap(), LogLevel::Off);
        assert!(LogLevel::parse("bogus").is_err());
    }

    #[test]
    fn formats_full_error_chain() {
        let e = anyhow::anyhow!("connection refused")
            .context("tcp connect 1.2.3.4:443")
            .context("dialing vless outbound 'proxy'");
        let s = format_error_chain(&e);
        assert!(s.contains("dialing vless outbound 'proxy'"));
        assert!(s.contains("├─ caused by: tcp connect 1.2.3.4:443"));
        assert!(s.contains("└─ root: connection refused"));
    }

    #[test]
    fn describes_os_errno() {
        #[cfg(unix)]
        {
            let s = describe_os_error(libc::EPERM);
            assert!(s.contains("EPERM"));
            assert!(s.contains("CAP_NET_ADMIN"));
        }
        #[cfg(windows)]
        {
            let s = describe_os_error(5);
            assert!(s.contains("ERROR_ACCESS_DENIED"));
            assert!(s.contains("Administrator"));
        }
    }
}

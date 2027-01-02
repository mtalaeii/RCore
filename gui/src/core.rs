//! Multi-core child process manager for `rcore` (default/recommended),
//! `sing-box`, and `xray`, plus latency probes and binary auto-detection.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::downloader::managed_cores_dir;
use crate::profile::{
    effective_core_log_level, runtime_config_path, CoreEngine, GuiSettings, Profile,
};

const MAX_LOG_LINES: usize = 1000;

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub level: LogLevelTag,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevelTag {
    Info,
    Warn,
    Error,
    Debug,
}

impl LogLevelTag {
    pub fn classify(line: &str) -> Self {
        let up = line.to_ascii_uppercase();
        if up.contains("[ERROR]")
            || up.contains("[FATAL]")
            || up.contains("[ERR]")
            || up.contains(" ERROR ")
            || up.contains("ERROR[")
            || up.starts_with("ERROR")
            || up.contains("FATAL")
        {
            Self::Error
        } else if up.contains("[WARN")
            || up.contains(" WARN ")
            || up.contains("WARN[")
            || up.starts_with("WARN")
        {
            Self::Warn
        } else if up.contains("[DEBUG]")
            || up.contains("[TRACE]")
            || up.contains("[DBG]")
            || up.contains(" DEBUG ")
            || up.contains("DEBUG[")
            || up.starts_with("DEBUG")
            || up.contains(" TRACE ")
            || up.contains("TRACE[")
            || up.starts_with("TRACE")
        {
            Self::Debug
        } else {
            Self::Info
        }
    }
}

fn parse_elevated_worker_pid(line: &str) -> Option<u32> {
    let idx = line.find("elevated worker ready (pid=")?;
    let rest = &line[idx + "elevated worker ready (pid=".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok().filter(|&p| p > 0)
}

/// Resolve the binary path for a chosen `CoreEngine`:
/// 1. User-specified custom path (if set)
/// 2. Managed downloaded core inside `~/.config/rcore-gui/cores/` (or `%APPDATA%\rcore-gui\cores\`)
/// 3. Sibling next to the `rcore-gui` executable
/// 4. System `PATH`
pub fn resolve_core_binary(engine: CoreEngine, custom_path: &str) -> Option<PathBuf> {
    let custom = custom_path.trim();
    if !custom.is_empty() {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
    }

    let base_name = engine.binary_name();
    let exe_name = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };

    // Check managed downloaded cores directory
    let managed = managed_cores_dir().join(&exe_name);
    if managed.is_file() {
        return Some(managed);
    }

    // Check next to `rcore-gui` executable
    if let Ok(self_exe) = std::env::current_exe() {
        if let Some(dir) = self_exe.parent() {
            let sibling = dir.join(&exe_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    // Check PATH
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(&exe_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(windows)]
fn apply_no_window(cmd: &mut Command) {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn apply_no_window(_cmd: &mut Command) {}

/// Shared state between the Iced UI thread and background core process monitor tasks.
pub struct CoreRuntime {
    pub running: Arc<AtomicBool>,
    pub logs: Arc<Mutex<VecDeque<LogEntry>>>,
    generation: Arc<AtomicU64>,
    child_pid: Arc<Mutex<Option<u32>>>,
    worker_pid: Arc<Mutex<Option<u32>>>,
    kill_tx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    pub started_at: Arc<Mutex<Option<Instant>>>,
}

impl CoreRuntime {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            generation: Arc::new(AtomicU64::new(0)),
            child_pid: Arc::new(Mutex::new(None)),
            worker_pid: Arc::new(Mutex::new(None)),
            kill_tx: Arc::new(Mutex::new(None)),
            started_at: Arc::new(Mutex::new(None)),
        }
    }

    pub fn core_pid(&self) -> Option<u32> {
        self.worker_pid
            .lock()
            .ok()
            .and_then(|g| *g)
            .or_else(|| self.child_pid.lock().ok().and_then(|g| *g))
    }

    pub fn push_log(&self, level: LogLevelTag, text: impl Into<String>) {
        push_log_to(&self.logs, level, text.into());
    }

    pub fn clear_logs(&self) {
        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn uptime_secs(&self) -> u64 {
        if !self.is_running() {
            return 0;
        }
        self.started_at
            .lock()
            .ok()
            .and_then(|g| g.map(|t| t.elapsed().as_secs()))
            .unwrap_or(0)
    }

    pub fn start(
        &self,
        profile: &Profile,
        settings: &GuiSettings,
        runtime_json: &str,
    ) -> Result<String> {
        // Stop any previous core and wait briefly for it to exit cleanly so local ports
        // (1080/8080/47821) and Wintun adapter `rcore0` are released BEFORE the new core binds.
        let had_prev = self.child_pid.lock().ok().and_then(|g| *g).is_some();
        self.stop();
        if had_prev {
            for _ in 0..45 {
                if self.child_pid.lock().ok().and_then(|g| *g).is_none() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        let my_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let engine = settings.core;
        #[cfg(not(unix))]
        let is_windows_elevated = cfg!(windows)
            && engine == CoreEngine::Rcore
            && (settings.system_tun || settings.geoshield_enabled);
        let Some(bin) = resolve_core_binary(engine, settings.custom_path_for(engine)) else {
            bail!(
                "Core binary '{}' not found! Place it next to rcore-gui, add it to PATH, or set its path in Core Manager.",
                engine.binary_name()
            );
        };

        let cfg_path = runtime_config_path(engine);
        if let Some(parent) = cfg_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&cfg_path, runtime_json)
            .with_context(|| format!("writing runtime config '{}'", cfg_path.display()))?;

        let cfg_str = cfg_path.to_string_lossy().to_string();
        #[cfg(target_os = "linux")]
        let use_pkexec_exec = prepare_linux_tun_privileges(&bin, engine, settings, &self.logs)?;
        #[cfg(target_os = "macos")]
        let use_pkexec_exec = {
            prepare_macos_tun_privileges(&bin, engine, settings, &self.logs)?;
            false
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let use_pkexec_exec = false;

        let mut cmd = build_core_command(&bin, engine, &cfg_str, settings, use_pkexec_exec);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        // On Windows, keep stdin piped so dropping stdin signals our hidden elevated
        // `rcore.exe` TUN wrapper to cleanly shut down Wintun and restore routes/DNS.
        #[cfg(windows)]
        cmd.stdin(Stdio::piped());
        #[cfg(not(windows))]
        cmd.stdin(Stdio::null());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning core '{}' ({})", engine, bin.display()))?;
        let pid = child.id();

        let child_stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        self.running.store(true, Ordering::Release);
        if let Ok(mut g) = self.child_pid.lock() {
            *g = pid;
        }
        if let Ok(mut g) = self.worker_pid.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.started_at.lock() {
            *g = Some(Instant::now());
        }

        self.push_log(
            LogLevelTag::Debug,
            format!(
                "[DEBUG] [gui] spawn engine={} pid={:?} bin={} cfg={} level={} (capture={}) tun={} sysproxy={} socks={} http={}",
                engine.binary_name(),
                pid,
                bin.display(),
                cfg_path.display(),
                settings.log_level,
                effective_core_log_level(&settings.log_level),
                settings.system_tun,
                settings.system_proxy,
                settings.socks_port,
                settings.http_port,
            ),
        );

        let (ktx, mut krx) = tokio::sync::oneshot::channel::<()>();
        if let Ok(mut g) = self.kill_tx.lock() {
            *g = Some(ktx);
        }

        let logs_out = self.logs.clone();
        let worker_pid_out = self.worker_pid.clone();
        let tun_via_setcap = settings.system_tun && !use_pkexec_exec;
        if let Some(out) = stdout {
            tokio::spawn(async move {
                let mut reader = BufReader::new(out).lines();
                let mut hinted = false;
                while let Ok(Some(line)) = reader.next_line().await {
                    if let Some(wpid) = parse_elevated_worker_pid(&line) {
                        if let Ok(mut g) = worker_pid_out.lock() {
                            *g = Some(wpid);
                        }
                    }
                    let lvl = LogLevelTag::classify(&line);
                    let needs_hint = tun_via_setcap
                        && !hinted
                        && (line.contains("TUN mode requires root privileges")
                            || line.contains("a terminal is required"));
                    push_log_to(&logs_out, lvl, line);
                    if needs_hint {
                        hinted = true;
                        push_log_to(
                            &logs_out,
                            LogLevelTag::Warn,
                            "[gui] HINT: setcap is installed on your core binary, but it still asked for root. Update your `rcore` binary to the latest build (or open Settings -> Core Manager -> Download rcore) so it recognizes CAP_NET_ADMIN without sudo!".into(),
                        );
                    }
                }
            });
        }

        let logs_err = self.logs.clone();
        let worker_pid_err = self.worker_pid.clone();
        if let Some(err) = stderr {
            tokio::spawn(async move {
                let mut reader = BufReader::new(err).lines();
                let mut hinted = false;
                while let Ok(Some(line)) = reader.next_line().await {
                    if let Some(wpid) = parse_elevated_worker_pid(&line) {
                        if let Ok(mut g) = worker_pid_err.lock() {
                            *g = Some(wpid);
                        }
                    }
                    let lvl = LogLevelTag::classify(&line);
                    let needs_hint = tun_via_setcap
                        && !hinted
                        && (line.contains("TUN mode requires root privileges")
                            || line.contains("a terminal is required"));
                    push_log_to(&logs_err, lvl, line);
                    if needs_hint {
                        hinted = true;
                        push_log_to(
                            &logs_err,
                            LogLevelTag::Warn,
                            "[gui] HINT: setcap is installed on your core binary, but it still asked for root. Update your `rcore` binary to the latest build (or open Settings -> Core Manager -> Download rcore) so it recognizes CAP_NET_ADMIN without sudo!".into(),
                        );
                    }
                }
            });
        }

        let running_flag = self.running.clone();
        let gen_arc = self.generation.clone();
        let logs_exit = self.logs.clone();
        let pid_arc = self.child_pid.clone();
        let worker_pid_arc = self.worker_pid.clone();
        let started_arc = self.started_at.clone();
        let engine_label = engine.short_label().to_string();

        tokio::spawn(async move {
            let mut held_stdin = child_stdin;
            tokio::select! {
                _ = &mut krx => {
                    // Drop stdin first so Windows elevated `rcore` wrapper detects EOF and
                    // cleanly tears down Wintun & routes before any hard kill.
                    drop(held_stdin.take());
                    // Send SIGTERM first on Unix so `rcore` TUN cleanly restores routes & /etc/resolv.conf.
                    #[cfg(unix)]
                    if let Some(p) = child.id() {
                        let _ = Command::new("kill")
                            .args(["-TERM", &p.to_string()])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .await;
                        if tokio::time::timeout(Duration::from_millis(1200), child.wait()).await.is_err() {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        if is_windows_elevated {
                            // Elevated wrapper watches stdin EOF and signals Wintun/GeoShield restore
                            if tokio::time::timeout(Duration::from_millis(2200), child.wait()).await.is_err() {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                            }
                        } else {
                            // Non-elevated child doesn't watch stdin EOF — terminate right away so
                            // switching profiles frees SOCKS/HTTP ports immediately without hanging.
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                        }
                    }
                    push_log_to(&logs_exit, LogLevelTag::Info, format!("[gui] stopped {engine_label}"));
                }
                status = child.wait() => {
                    drop(held_stdin.take());
                    let msg = match status {
                        Ok(s) => format!("[gui] {engine_label} exited ({s})"),
                        Err(e) => format!("[gui] {engine_label} wait error: {e}"),
                    };
                    push_log_to(&logs_exit, LogLevelTag::Warn, msg);
                }
            }
            // Only clear live state if no newer core generation has been started since us!
            if gen_arc.load(Ordering::Acquire) == my_gen {
                running_flag.store(false, Ordering::Release);
                if let Ok(mut g) = pid_arc.lock() {
                    *g = None;
                }
                if let Ok(mut g) = worker_pid_arc.lock() {
                    *g = None;
                }
                if let Ok(mut g) = started_arc.lock() {
                    *g = None;
                }
            }
        });

        let msg = format!(
            "[gui] started {} ({}) -> {} ({}:{})",
            engine.short_label(),
            bin.display(),
            profile.name,
            profile.address,
            profile.port
        );
        self.push_log(LogLevelTag::Info, msg.clone());
        Ok(msg)
    }

    pub fn stop(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut g) = self.kill_tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(());
            }
        }
        self.running.store(false, Ordering::Release);
        if let Ok(mut g) = self.started_at.lock() {
            *g = None;
        }
    }

    /// Stop the core and wait briefly for the child process to exit cleanly
    /// (used when completely exiting the application so TUN/proxy shuts down cleanly).
    pub fn stop_and_wait(&self) {
        let pid = self.child_pid.lock().ok().and_then(|g| *g);
        self.stop();
        if let Some(p) = pid {
            #[cfg(unix)]
            {
                let _ = std::process::Command::new("kill")
                    .args(["-TERM", &p.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            for _ in 0..55 {
                if self.child_pid.lock().ok().and_then(|g| *g).is_none() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            #[cfg(unix)]
            {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", &p.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = std::process::Command::new("taskkill")
                    .args(["/F", "/PID", &p.to_string()])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

fn push_log_to(logs: &Arc<Mutex<VecDeque<LogEntry>>>, level: LogLevelTag, text: String) {
    if let Ok(mut q) = logs.lock() {
        if q.len() >= MAX_LOG_LINES {
            q.pop_front();
        }
        q.push_back(LogEntry { level, text });
    }
}

fn build_core_command(
    bin: &Path,
    engine: CoreEngine,
    cfg_path: &str,
    settings: &GuiSettings,
    use_pkexec: bool,
) -> Command {
    let core_log_level = effective_core_log_level(&settings.log_level);
    let mut args: Vec<String> = match engine {
        CoreEngine::Rcore => {
            let mut a = vec![
                "run".into(),
                "-c".into(),
                cfg_path.into(),
                "-L".into(),
                core_log_level.into(),
                "--no-color".into(),
            ];
            if settings.geoshield_enabled {
                a.push("--geoshield".into());
                a.push("--geoshield-port".into());
                let bridge_port = if settings.geoshield_bridge_enabled {
                    settings.geoshield_bridge_port
                } else {
                    0
                };
                a.push(bridge_port.to_string());
                a.push("--geoshield-poll".into());
                a.push(settings.geoshield_poll_secs.clamp(15, 600).to_string());
                let preset = settings.geoshield_preset.trim();
                if !preset.is_empty() {
                    a.push("--geoshield-preset".into());
                    a.push(preset.into());
                }
                if !settings.geoshield_sync_tz {
                    a.push("--geoshield-no-tz".into());
                }
                if !settings.geoshield_sync_locale {
                    a.push("--geoshield-no-locale".into());
                }
                if !settings.geoshield_spoof_location {
                    a.push("--geoshield-no-location".into());
                }
                if !settings.geoshield_webrtc {
                    a.push("--geoshield-no-webrtc".into());
                } else if !settings.geoshield_webrtc_strict {
                    a.push("--geoshield-webrtc-standard".into());
                }
                if !settings.geoshield_doh {
                    a.push("--geoshield-no-doh".into());
                }
                if !settings.geoshield_block_ipv6 {
                    a.push("--geoshield-no-ipv6-block".into());
                }
                if !settings.geoshield_kill_switch {
                    a.push("--geoshield-no-kill-switch".into());
                }
            }
            a
        }
        CoreEngine::SingBox => vec!["run".into(), "-c".into(), cfg_path.into()],
        CoreEngine::Xray => vec!["run".into(), "-c".into(), cfg_path.into()],
    };

    if use_pkexec {
        let mut cmd = Command::new("pkexec");
        cmd.arg(bin);
        cmd.args(&args);
        cmd
    } else {
        let mut cmd = Command::new(bin);
        cmd.args(args.drain(..));
        apply_no_window(&mut cmd);
        cmd
    }
}

#[cfg(target_os = "macos")]
fn prepare_macos_tun_privileges(
    bin: &Path,
    engine: CoreEngine,
    settings: &GuiSettings,
    logs: &Arc<Mutex<VecDeque<LogEntry>>>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let needs_priv = settings.system_tun
        || (engine == CoreEngine::Rcore && settings.geoshield_enabled);
    if !needs_priv {
        return Ok(());
    }
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    let target = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    if let Ok(meta) = std::fs::metadata(&target) {
        // Already owned by root with setuid bit (0o4000) -> zero password prompts!
        if meta.uid() == 0 && (meta.mode() & 0o4000) != 0 {
            return Ok(());
        }
    }

    let target_str = target.to_string_lossy();
    let escaped_sh = target_str.replace('\'', "'\\''");
    let shell_cmd = format!(
        "chown root:wheel '{}' && chmod 4755 '{}'",
        escaped_sh, escaped_sh
    );
    let escaped_as = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"rcore needs one-time administrator approval to enable macOS System TUN / GeoShield on {}.\"",
        escaped_as,
        engine.binary_name()
    );

    push_log_to(
        logs,
        LogLevelTag::Info,
        format!(
            "[gui] Requesting one-time macOS administrator approval for {} TUN/GeoShield...",
            engine.binary_name()
        ),
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .output()
        .context("invoking osascript for macOS administrator authorization")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "macOS administrator authorization failed or was cancelled: {}",
            stderr.trim()
        );
    }
    push_log_to(
        logs,
        LogLevelTag::Info,
        format!(
            "[gui] macOS TUN/GeoShield privilege setup succeeded for {} (no future password prompts needed)",
            target.display()
        ),
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn find_linux_sys_bin(name: &str) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn has_tun_caps(bin: &Path, engine: CoreEngine) -> bool {
    let Some(getcap) = find_linux_sys_bin("getcap") else {
        return false;
    };
    let target = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    let Ok(out) = std::process::Command::new(getcap).arg(&target).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let has_net_admin = text.contains("cap_net_admin");
    match engine {
        // rcore also updates /etc/resolv.conf & /run backup for anti-poisoning DNS hijack.
        CoreEngine::Rcore => has_net_admin && text.contains("cap_dac_override"),
        _ => has_net_admin,
    }
}

#[cfg(target_os = "linux")]
fn is_no_new_privs() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("NoNewPrivs:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .map(|v| v == "1")
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn is_path_on_nosuid_mount(path: &Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let path_str = path.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_nosuid = false;
    for line in info.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let mount_point = cols[4].replace("\\040", " ");
        let mount_opts = cols[5];
        let matches_prefix = mount_point == "/"
            || path_str.as_ref() == mount_point
            || (path_str.starts_with(&mount_point)
                && path_str.as_bytes().get(mount_point.len()) == Some(&b'/'));
        if matches_prefix && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best_nosuid = mount_opts.split(',').any(|o| o == "nosuid");
        }
    }
    best_nosuid
}

/// Ensure Linux privileges once via `pkexec setcap` (like Throne / NekoRay / v2rayN)
/// for TUN mode and/or GeoShield OS sync so the user is only prompted for a password
/// on the FIRST run, never again. Returns `Ok(true)` only if `setcap` is unavailable
/// (or blocked by `nosuid`/`NoNewPrivs`) and per-run `pkexec` fallback is required.
#[cfg(target_os = "linux")]
fn prepare_linux_tun_privileges(
    bin: &Path,
    engine: CoreEngine,
    settings: &GuiSettings,
    logs: &Arc<Mutex<VecDeque<LogEntry>>>,
) -> Result<bool> {
    let needs_geoshield = engine == CoreEngine::Rcore && settings.geoshield_enabled;
    if (!settings.system_tun && !needs_geoshield) || is_linux_root() {
        return Ok(false);
    }
    let pkexec = find_linux_sys_bin("pkexec");
    let target = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    let reason = match (settings.system_tun, needs_geoshield) {
        (true, true) => "TUN + GeoShield",
        (true, false) => "TUN",
        (false, true) => "GeoShield",
        (false, false) => unreachable!(),
    };

    if is_no_new_privs() || is_path_on_nosuid_mount(&target) {
        push_log_to(
            logs,
            LogLevelTag::Warn,
            format!(
                "[gui] file capabilities (setcap) cannot take effect on '{}' (nosuid mount or NoNewPrivs); falling back to pkexec for {reason}",
                target.display()
            ),
        );
        return Ok(pkexec.is_some());
    }

    if has_tun_caps(&target, engine) {
        return Ok(false);
    }

    let setcap = find_linux_sys_bin("setcap");

    if let (Some(pkexec_bin), Some(setcap_bin)) = (pkexec.as_ref(), setcap.as_ref()) {
        let caps = match engine {
            CoreEngine::Rcore => "cap_net_admin,cap_net_bind_service,cap_net_raw,cap_dac_override=ep",
            _ => "cap_net_admin,cap_net_bind_service,cap_net_raw=ep",
        };
        push_log_to(
            logs,
            LogLevelTag::Info,
            format!(
                "[gui] granting one-time Linux {reason} capabilities (setcap) to {} — future runs will not ask for a password",
                target.display()
            ),
        );
        let status = std::process::Command::new(pkexec_bin)
            .arg(setcap_bin)
            .arg(caps)
            .arg(&target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        match status {
            Ok(s) if s.success() && has_tun_caps(&target, engine) => {
                push_log_to(
                    logs,
                    LogLevelTag::Info,
                    format!(
                        "[gui] {reason} capabilities granted permanently to {}",
                        target.display()
                    ),
                );
                return Ok(false);
            }
            Ok(s) if matches!(s.code(), Some(126) | Some(127)) => {
                bail!("{reason} authorization cancelled by user");
            }
            _ => {
                push_log_to(
                    logs,
                    LogLevelTag::Warn,
                    "[gui] setcap did not apply (filesystem may not support xattrs); falling back to pkexec".into(),
                );
            }
        }
    }

    Ok(pkexec.is_some())
}

#[cfg(target_os = "linux")]
fn is_linux_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .map(|euid| euid == "0")
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    RealDelay,
    Ws,
    Tcping,
    Ping,
    Loss,
    All,
    Info,
    GeoShieldCheck,
    GeoShieldRestore,
}

impl DiagnosticKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::RealDelay => "Real-Delay",
            Self::Ws => "WebSocket (WS)",
            Self::Tcping => "TCPing",
            Self::Ping => "ICMP Ping",
            Self::Loss => "Packet Loss",
            Self::All => "Full Diagnostics",
            Self::Info => "Profile Info",
            Self::GeoShieldCheck => "GeoShield Leak Audit",
            Self::GeoShieldRestore => "GeoShield Restore",
        }
    }
}

/// Run any built-in `rcore` CLI diagnostic (`real-delay`, `ws`, `tcping`, `ping`, `loss`, `all`, `info`)
/// against a single profile without starting the full tunnel.
/// Returns `(profile_id, kind, short_table_badge, parsed_ms, full_cli_output)`.
pub async fn run_rcore_diagnostic(
    rcore_custom_path: String,
    profile: Profile,
    kind: DiagnosticKind,
    diag_url: String,
    ws_url: String,
    count: u32,
    timeout_per_probe: u32,
) -> (u64, DiagnosticKind, Option<String>, Option<u32>, String) {
    let n_val = count.clamp(1, 50);
    let t_val = timeout_per_probe.clamp(2, 30);
    let n_str = n_val.to_string();
    let t_str = t_val.to_string();

    if let Some(rcore_bin) = resolve_core_binary(CoreEngine::Rcore, &rcore_custom_path) {
        let mut cmd = Command::new(&rcore_bin);
        let timeout_secs: u64 = match kind {
            DiagnosticKind::RealDelay => {
                cmd.args(["real-delay", "-c", &profile.raw, "-n", &n_str, "-t", &t_str, "--no-color"]);
                if !diag_url.trim().is_empty() {
                    cmd.args(["--url", diag_url.trim()]);
                }
                (n_val as u64 * t_val as u64).clamp(12, 90)
            }
            DiagnosticKind::Ws => {
                cmd.args(["ws", "-c", &profile.raw, "-n", &n_str, "-t", &t_str, "--no-color"]);
                if !ws_url.trim().is_empty() {
                    cmd.args(["--url", ws_url.trim()]);
                }
                (n_val as u64 * t_val as u64 + 8).clamp(20, 120)
            }
            DiagnosticKind::Tcping => {
                cmd.args(["tcping", "-c", &profile.raw, "-n", &n_str, "-t", &t_str, "--no-color"]);
                (n_val as u64 * t_val as u64 + 4).clamp(10, 60)
            }
            DiagnosticKind::Ping => {
                cmd.args(["ping", "-c", &profile.raw, "-n", &n_str, "-t", &t_str, "--no-color"]);
                (n_val as u64 * t_val as u64 + 4).clamp(10, 60)
            }
            DiagnosticKind::Loss => {
                let loss_n = n_val.max(5).to_string();
                cmd.args(["loss", "-c", &profile.raw, "-n", &loss_n, "-t", &t_str, "--no-color"]);
                if !diag_url.trim().is_empty() {
                    cmd.args(["--url", diag_url.trim()]);
                }
                (n_val.max(5) as u64 * t_val as u64 + 15).clamp(35, 180)
            }
            DiagnosticKind::All => {
                cmd.args(["all", "-c", &profile.raw, "-n", &n_str, "-t", &t_str, "--no-color"]);
                if !diag_url.trim().is_empty() {
                    cmd.args(["--url", diag_url.trim()]);
                }
                if !ws_url.trim().is_empty() {
                    cmd.args(["--ws-url", ws_url.trim()]);
                }
                (n_val as u64 * t_val as u64 * 3 + 15).clamp(45, 180)
            }
            DiagnosticKind::Info => {
                cmd.args(["info", "-c", &profile.raw, "--no-color"]);
                8
            }
            DiagnosticKind::GeoShieldCheck => {
                cmd.args(["geoshield", "check", "-c", &profile.raw, "--no-color"]);
                20
            }
            DiagnosticKind::GeoShieldRestore => {
                cmd.args(["geoshield", "restore", "--no-color"]);
                15
            }
        };
        apply_no_window(&mut cmd);

        match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
            Ok(Ok(out)) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let combined = if stderr.trim().is_empty() {
                    stdout.to_string()
                } else if stdout.trim().is_empty() {
                    stderr.to_string()
                } else {
                    format!("{stdout}\n{stderr}")
                };
                let (badge, ms) = summarize_diagnostic_output(kind, &combined, out.status.success());
                let header = format!(
                    "=== {} :: {} ({}:{}) ===\n{}",
                    kind.label(),
                    profile.name,
                    profile.address,
                    profile.port,
                    combined.trim()
                );
                return (profile.id, kind, badge, ms, header);
            }
            Ok(Err(e)) => {
                return (
                    profile.id,
                    kind,
                    Some("Error".into()),
                    None,
                    format!("[diag] failed running rcore {}: {e}", kind.label()),
                );
            }
            Err(_) => {
                return (
                    profile.id,
                    kind,
                    Some("Timeout".into()),
                    None,
                    format!("[diag] {} timed out for {}", kind.label(), profile.name),
                );
            }
        }
    }

    // Fallback when `rcore` binary is not installed yet: direct TCP handshake for RealDelay/Tcping
    if matches!(kind, DiagnosticKind::RealDelay | DiagnosticKind::Tcping) {
        let start = Instant::now();
        let target = format!("{}:{}", profile.address, profile.port);
        return match tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect(&target),
        )
        .await
        {
            Ok(Ok(_)) => {
                let ms = start.elapsed().as_millis().max(1) as u32;
                (
                    profile.id,
                    kind,
                    Some(format!("TCP {ms} ms")),
                    Some(ms),
                    format!(
                        "[diag] {} TCP connect: {ms} ms (download `rcore` in Core Manager for full real-delay / WS / loss / ICMP diagnostics)",
                        profile.name
                    ),
                )
            }
            _ => (
                profile.id,
                kind,
                Some("Timeout".into()),
                None,
                format!("[diag] {} TCP connect timed out", profile.name),
            ),
        };
    }

    (
        profile.id,
        kind,
        Some("Needs rcore".into()),
        None,
        format!(
            "[diag] '{}' requires the `rcore` core binary. Open Settings -> Core Manager and click ⬇ Download next to rcore.",
            kind.label()
        ),
    )
}

fn parse_stats_summary_line(line: &str) -> Option<(Option<usize>, Option<String>, Option<u32>)> {
    if !line.contains("sent ") || !line.contains("min/avg/max/med") {
        return None;
    }

    let ok_count = line.find("ok ").and_then(|pos| {
        let rest = &line[pos + 3..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<usize>().ok()
    });

    let loss_str = line.find("loss ").and_then(|pos| {
        let rest = &line[pos + 5..];
        let tok: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '%')
            .collect();
        if tok.ends_with('%') && tok.len() > 1 {
            Some(tok)
        } else {
            None
        }
    });

    let avg_ms = line.find("min/avg/max/med ").and_then(|pos| {
        let rest = line[pos + "min/avg/max/med ".len()..].trim_start();
        let quad = rest.split_whitespace().next()?;
        let avg_tok = quad.split('/').nth(1)?;
        let val = avg_tok.parse::<f64>().ok()?;
        Some(val.round().max(1.0) as u32)
    });

    Some((ok_count, loss_str, avg_ms))
}

fn parse_percent_token(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        if let Some(num) = tok.strip_suffix('%') {
            if num.parse::<f64>().is_ok() {
                return Some(tok.to_string());
            }
        }
    }
    None
}

fn parse_single_probe_ms(line: &str) -> Option<u32> {
    let l = line.trim();
    if let Some(pos) = l.find("avg=") {
        let rest = &l[pos + 4..];
        let num: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Ok(v) = num.parse::<f64>() {
            return Some(v.round().max(1.0) as u32);
        }
    }
    let parts: Vec<&str> = l.split_whitespace().collect();
    // `#1   1153.1 ms`
    if parts.len() >= 3 && parts[0].starts_with('#') && parts[2] == "ms" {
        if let Ok(v) = parts[1].parse::<f64>() {
            return Some(v.round().max(1.0) as u32);
        }
    }
    // `seq 1   42.5 ms` or `msg #1   210.4 ms`
    if parts.len() >= 4
        && (parts[0] == "seq" || parts[0] == "msg")
        && parts[3] == "ms"
    {
        if let Ok(v) = parts[2].parse::<f64>() {
            return Some(v.round().max(1.0) as u32);
        }
    }
    None
}

fn parse_ws_handshake_ms(line: &str) -> Option<u32> {
    let l = line.trim();
    if !l.starts_with("handshake OK") {
        return None;
    }
    let pos = l.find(" in ")?;
    let rest = &l[pos + 4..];
    let num: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let v = num.parse::<f64>().ok()?;
    Some(v.round().max(1.0) as u32)
}

fn is_full_loss(loss: &str) -> bool {
    loss.strip_suffix('%')
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v >= 99.95)
        .unwrap_or(false)
}

fn is_zero_loss(loss: &str) -> bool {
    loss.strip_suffix('%')
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v <= 0.05)
        .unwrap_or(false)
}

fn summarize_diagnostic_output(
    kind: DiagnosticKind,
    text: &str,
    ok: bool,
) -> (Option<String>, Option<u32>) {
    if matches!(
        kind,
        DiagnosticKind::Info | DiagnosticKind::GeoShieldCheck | DiagnosticKind::GeoShieldRestore
    ) {
        return (None, None);
    }
    if !ok {
        return (Some("Fail".into()), None);
    }

    let mut last_summary: Option<(Option<usize>, Option<String>, Option<u32>)> = None;
    let mut fallback_ms: Option<u32> = None;
    let mut ws_handshake_ms: Option<u32> = None;
    let mut in_packet_loss_section = false;
    let mut proxy_loss: Option<String> = None;
    let mut tcp_loss: Option<String> = None;
    let mut icmp_loss: Option<String> = None;
    let mut all_real_delay_ms: Option<u32> = None;
    let mut all_real_delay_loss: Option<String> = None;
    let mut all_not_working = false;

    for line in text.lines() {
        let l = line.trim();
        if l.starts_with("== Packet loss ==") {
            in_packet_loss_section = true;
            continue;
        }
        if in_packet_loss_section {
            if let Some(rest) = l.strip_prefix("Proxy HTTP") {
                proxy_loss = parse_percent_token(rest);
            } else if let Some(rest) = l.strip_prefix("TCP connect") {
                tcp_loss = parse_percent_token(rest);
            } else if let Some(rest) = l.strip_prefix("ICMP") {
                icmp_loss = parse_percent_token(rest);
            }
            continue;
        }

        if let Some(summary) = parse_stats_summary_line(l) {
            last_summary = Some(summary);
        }
        if fallback_ms.is_none() {
            fallback_ms = parse_single_probe_ms(l);
        }
        if ws_handshake_ms.is_none() {
            ws_handshake_ms = parse_ws_handshake_ms(l);
        }

        if kind == DiagnosticKind::All {
            if let Some(rest) = l.strip_prefix("Real delay") {
                // Summary table row: `Real delay   320.0 ms   300.0 ms   12.0 ms   0.0%`
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 2 && parts[1] == "ms" {
                    if let Ok(v) = parts[0].parse::<f64>() {
                        all_real_delay_ms = Some(v.round().max(1.0) as u32);
                    }
                }
                if let Some(pct) = parse_percent_token(rest) {
                    all_real_delay_loss = Some(pct);
                }
            }
            if l.starts_with("Proxy status") && l.contains("NOT WORKING") {
                all_not_working = true;
            }
        }
    }

    let (ok_count, summary_loss, summary_ms) = last_summary.unwrap_or((None, None, None));
    let lower = text.to_ascii_lowercase();

    match kind {
        DiagnosticKind::Loss => {
            let primary_loss = proxy_loss
                .or(tcp_loss)
                .or(icmp_loss)
                .or(summary_loss);
            let ms = summary_ms.or(fallback_ms);
            match (primary_loss, ms) {
                (Some(loss), _) if is_full_loss(&loss) => (Some(format!("Loss {loss}")), None),
                (Some(loss), Some(ms)) => (Some(format!("{loss} | {ms}ms")), Some(ms)),
                (Some(loss), None) => (Some(format!("Loss {loss}")), None),
                (None, Some(ms)) => (Some(format!("{ms} ms")), Some(ms)),
                (None, None) => (Some("Fail".into()), None),
            }
        }
        DiagnosticKind::Ws => {
            let ms = summary_ms.or(fallback_ms);
            if let Some(ms) = ms {
                let badge = match summary_loss {
                    Some(ref l) if !is_zero_loss(l) => format!("WS {ms}ms ({l})"),
                    _ => format!("WS {ms} ms"),
                };
                (Some(badge), Some(ms))
            } else if let Some(hs) = ws_handshake_ms {
                (Some(format!("WS HS {hs}ms")), Some(hs))
            } else if lower.contains("timeout") && !lower.contains("failed:") {
                (Some("WS Timeout".into()), None)
            } else {
                (Some("WS Fail".into()), None)
            }
        }
        DiagnosticKind::All => {
            if all_not_working {
                return (Some("Fail".into()), None);
            }
            let ms = all_real_delay_ms.or(summary_ms).or(fallback_ms);
            let loss = all_real_delay_loss.or(summary_loss);
            match (ms, loss) {
                (Some(ms), Some(l)) => (Some(format!("{ms}ms ({l})")), Some(ms)),
                (Some(ms), None) => (Some(format!("{ms} ms")), Some(ms)),
                (None, Some(l)) if is_full_loss(&l) => (Some(format!("Loss {l}")), None),
                (None, _) => (Some("Fail".into()), None),
            }
        }
        DiagnosticKind::RealDelay | DiagnosticKind::Tcping | DiagnosticKind::Ping => {
            let ms = if ok_count == Some(0) {
                None
            } else {
                summary_ms.or(fallback_ms)
            };
            if let Some(ms) = ms {
                let badge = match kind {
                    DiagnosticKind::RealDelay => format!("{ms} ms"),
                    DiagnosticKind::Tcping => format!("TCP {ms} ms"),
                    DiagnosticKind::Ping => format!("ICMP {ms} ms"),
                    _ => format!("{ms} ms"),
                };
                (Some(badge), Some(ms))
            } else if lower.contains("timeout") && !lower.contains("failed:") {
                (Some("Timeout".into()), None)
            } else {
                (Some("Fail".into()), None)
            }
        }
        DiagnosticKind::Info | DiagnosticKind::GeoShieldCheck | DiagnosticKind::GeoShieldRestore => {
            (None, None)
        }
    }
}

/// Probe a single profile's latency (shortcut for Real-Delay).
pub async fn probe_profile_latency(
    rcore_custom_path: String,
    profile: Profile,
    diag_url: String,
) -> (u64, Option<u32>, Option<String>, String) {
    let (id, _, badge, ms, out) = run_rcore_diagnostic(
        rcore_custom_path,
        profile,
        DiagnosticKind::RealDelay,
        diag_url,
        String::new(),
        2,
        6,
    )
    .await;
    (id, ms, badge, out)
}

/// Inspect a core binary's version string.
pub async fn check_core_version(engine: CoreEngine, custom_path: String) -> (CoreEngine, String) {
    let Some(bin) = resolve_core_binary(engine, &custom_path) else {
        return (engine, "Not found".into());
    };
    let ver_arg = match engine {
        CoreEngine::Rcore => "--version",
        CoreEngine::SingBox => "version",
        CoreEngine::Xray => "version",
    };
    let mut cmd = Command::new(&bin);
    cmd.arg(ver_arg);
    apply_no_window(&mut cmd);
    match tokio::time::timeout(Duration::from_secs(3), cmd.output()).await {
        Ok(Ok(out)) => {
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let summary = if first.is_empty() {
                format!("Found ({})", bin.display())
            } else {
                format!("{first} ({})", bin.display())
            };
            (engine, summary)
        }
        _ => (engine, format!("Found ({})", bin.display())),
    }
}

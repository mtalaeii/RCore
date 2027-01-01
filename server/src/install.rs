//! Zero-knowledge clean Linux VPS installer & systemd service manager
//! (`rcore-server install`, `uninstall`, `status`, `reset-admin`).

#![allow(unused_imports, dead_code)]

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::store::{generate_random_alnum, generate_random_hex, hash_password, Store};

const BIN_DEST: &str = "/usr/local/bin/rcore-server";
const SERVICE_PATH: &str = "/etc/systemd/system/rcore-server.service";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/rcore-server";

pub fn cmd_install(
    data_dir: &Path,
    panel_port: Option<u16>,
    public_host: Option<String>,
    username: Option<String>,
    password: Option<String>,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, panel_port, public_host, username, password);
        bail!("`rcore-server install` is supported on Linux VPS systems with systemd");
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            bail!("please run `sudo rcore-server install` as root");
        }

        // Stop existing service before updating binary or state.json so it cannot overwrite state on exit
        let _ = Command::new("systemctl")
            .args(["stop", "rcore-server"])
            .status();

        // 1. Copy current executable to /usr/local/bin/rcore-server
        let cur_exe = std::env::current_exe().context("locating current binary")?;
        let dest = Path::new(BIN_DEST);
        if cur_exe != dest {
            let tmp = Path::new("/usr/local/bin/rcore-server.new");
            fs::copy(&cur_exe, tmp)
                .with_context(|| format!("copying {} -> {}", cur_exe.display(), tmp.display()))?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp, fs::Permissions::from_mode(0o755))?;
            fs::rename(tmp, dest)?;
        }

        // Grant minimal capabilities for :443 binding + AF_PACKET NAT TSval inspection
        let _ = Command::new("setcap")
            .args(["cap_net_bind_service,cap_net_raw=+ep", BIN_DEST])
            .status();

        // 2. Initialize state.json with random strong credentials & default :443 REALITY inbound
        let (store, mut init_creds) = Store::load_or_init(data_dir)?;
        if panel_port.is_some()
            || public_host.is_some()
            || username.is_some()
            || password.is_some()
        {
            store.mutate(|s| {
                if let Some(p) = panel_port {
                    s.panel.port = p;
                }
                if let Some(h) = public_host {
                    s.panel.public_host = h;
                }
                let old_root = s.panel.username.clone();
                if let Some(ref u) = username {
                    if !u.trim().is_empty() {
                        s.panel.username = u.trim().to_string();
                    }
                }
                if let Some(ref pw) = password {
                    if !pw.is_empty() {
                        let salt = generate_random_hex(16);
                        let hash = hash_password(pw, &salt);
                        s.panel.password_salt = salt.clone();
                        s.panel.password_hash = hash.clone();
                        s.panel.jwt_secret = generate_random_hex(32);
                        sync_root_admin(&mut s.admins, &old_root, &s.panel.username, &salt, &hash);
                        if let Some(ref mut c) = init_creds {
                            c.username = s.panel.username.clone();
                            c.password = pw.clone();
                        }
                    }
                } else if username.is_some() {
                    let salt = s.panel.password_salt.clone();
                    let hash = s.panel.password_hash.clone();
                    sync_root_admin(&mut s.admins, &old_root, &s.panel.username, &salt, &hash);
                    if let Some(ref mut c) = init_creds {
                        c.username = s.panel.username.clone();
                    }
                }
            })?;
        }

        // 3. Write clean systemd service unit
        let unit = format!(
            "[Unit]\n\
             Description=rcore-server Pure-Rust Proxy Core & Web GUI Panel\n\
             After=network-online.target\n\
             Wants=network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             ExecStart={BIN_DEST} serve --data-dir {}\n\
             Restart=always\n\
             RestartSec=3\n\
             LimitNOFILE=1048576\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            data_dir.display()
        );
        fs::write(SERVICE_PATH, unit)
            .with_context(|| format!("writing systemd unit {SERVICE_PATH}"))?;

        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let _ = Command::new("systemctl")
            .args(["reset-failed", "rcore-server"])
            .status();
        let _ = Command::new("systemctl")
            .args(["enable", "rcore-server"])
            .status();
        let restart_status = Command::new("systemctl")
            .args(["restart", "rcore-server"])
            .status();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let active_out = Command::new("systemctl")
            .args(["is-active", "rcore-server"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        if restart_status.map(|s| !s.success()).unwrap_or(true) || active_out != "active" {
            eprintln!("[install] warning: rcore-server service state is '{active_out}':");
            let _ = Command::new("systemctl")
                .args(["status", "rcore-server", "--no-pager", "-n", "15"])
                .status();
        }

        let snap = store.snapshot();
        let host_disp = if !snap.panel.public_host.is_empty() {
            snap.panel.public_host.clone()
        } else {
            "<YOUR_SERVER_IP>".to_string()
        };

        println!("\n========================================================");
        println!("  rcore-server installed and running via systemd!");
        println!("========================================================");
        println!("  Data Dir  : {}", data_dir.display());
        println!(
            "  Panel URL : http://{host_disp}:{}{}",
            snap.panel.port, snap.panel.base_path
        );
        if let Some(c) = init_creds {
            println!("  Username  : {}", c.username);
            println!("  Password  : {}", c.password);
            println!("  (Save this password now — run `rcore-server reset-admin` to rotate later)");
        } else {
            println!("  Username  : {} (existing credentials preserved)", snap.panel.username);
        }
        println!("  Commands  : systemctl status rcore-server");
        println!("              journalctl -u rcore-server -f");
        println!("              sudo rcore-server uninstall");
        println!("========================================================\n");
        Ok(())
    }
}

pub fn cmd_uninstall(data_dir: &Path, purge: bool) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, purge);
        bail!("`rcore-server uninstall` is supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            bail!("please run `sudo rcore-server uninstall` as root");
        }
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "rcore-server"])
            .status();
        let _ = fs::remove_file(SERVICE_PATH);
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let _ = fs::remove_file(BIN_DEST);
        if purge {
            let _ = fs::remove_dir_all(data_dir);
            println!("rcore-server and {} completely removed.", data_dir.display());
        } else {
            println!(
                "rcore-server service & binary removed (state preserved in {}; pass --purge to delete data).",
                data_dir.display()
            );
        }
        Ok(())
    }
}

/// Keep the root sudo admin record in `s.admins` synchronized with `s.panel`
/// so old credentials cannot remain active in `s.admins`.
pub fn sync_root_admin(
    admins: &mut Vec<crate::model::AdminRecord>,
    old_username: &str,
    new_username: &str,
    salt: &str,
    hash: &str,
) {
    if let Some(a) = admins
        .iter_mut()
        .find(|a| a.username == old_username || a.username == new_username)
    {
        a.username = new_username.to_string();
        a.password_salt = salt.to_string();
        a.password_hash = hash.to_string();
        a.is_sudo = true;
    } else {
        admins.push(crate::model::AdminRecord {
            id: uuid::Uuid::new_v4().to_string(),
            username: new_username.to_string(),
            password_salt: salt.to_string(),
            password_hash: hash.to_string(),
            is_sudo: true,
            created_at: crate::model::now_secs(),
        });
    }
}

pub fn cmd_reset_admin(
    data_dir: &Path,
    username: Option<String>,
    password: Option<String>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    let unit_exists = Path::new(SERVICE_PATH).exists();

    // Stop running systemd service BEFORE mutating state.json so the running daemon's
    // periodic flush or shutdown hook cannot overwrite our new password with stale RAM state.
    #[cfg(target_os = "linux")]
    if unit_exists {
        let _ = Command::new("systemctl")
            .args(["stop", "rcore-server"])
            .status();
    }

    let (store, _) = Store::load_or_init(data_dir)?;
    let new_pass = password.unwrap_or_else(|| generate_random_alnum(16));
    let salt = generate_random_hex(16);
    let hash = hash_password(&new_pass, &salt);
    let (final_user, port, base, pub_host) = store.mutate(|s| {
        let old_user = s.panel.username.clone();
        if let Some(u) = username {
            if !u.trim().is_empty() {
                s.panel.username = u.trim().to_string();
            }
        }
        s.panel.password_salt = salt.clone();
        s.panel.password_hash = hash.clone();
        // Rotate signing secret to invalidate any old session tokens
        s.panel.jwt_secret = generate_random_hex(32);
        sync_root_admin(&mut s.admins, &old_user, &s.panel.username, &salt, &hash);
        (
            s.panel.username.clone(),
            s.panel.port,
            s.panel.base_path.clone(),
            s.panel.public_host.clone(),
        )
    })?;

    #[cfg(target_os = "linux")]
    let mut svc_state = "not-installed".to_string();
    #[cfg(target_os = "linux")]
    if unit_exists {
        let _ = Command::new("systemctl")
            .args(["reset-failed", "rcore-server"])
            .status();
        let restart_res = Command::new("systemctl")
            .args(["restart", "rcore-server"])
            .status();
        std::thread::sleep(std::time::Duration::from_millis(500));
        svc_state = Command::new("systemctl")
            .args(["is-active", "rcore-server"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inactive".to_string());
        if restart_res.map(|s| !s.success()).unwrap_or(true) || svc_state != "active" {
            eprintln!("[reset-admin] failed to restart rcore-server (state: {svc_state}):");
            let _ = Command::new("systemctl")
                .args(["status", "rcore-server", "--no-pager", "-n", "15"])
                .status();
        }
    }

    let host_disp = if pub_host.is_empty() {
        "<YOUR_SERVER_IP>".to_string()
    } else {
        pub_host
    };
    println!("Admin credentials updated:");
    println!("  Panel URL  : http://{host_disp}:{port}{base}");
    println!("  Username   : {final_user}");
    println!("  Password   : {new_pass}");
    #[cfg(target_os = "linux")]
    println!("  Service    : {svc_state}");
    Ok(())
}

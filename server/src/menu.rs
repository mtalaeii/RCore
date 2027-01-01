//! Interactive `x-ui`-style terminal management menu for `rcore-server`
//! (launched when running `rcore-server` with no subcommand, or `rcore-server menu`),
//! plus scriptable `rcore-server bind-domain` SSL/domain binding helper.

#![allow(unused_imports, dead_code)]

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::install;
use crate::model::{now_secs, Protocol, Security};
use crate::store::{
    generate_random_alnum, generate_reality_keypair, generate_short_id, generate_ss2022_key, Store,
};
use crate::transport::tls::{validate_pem_pair, write_self_signed_pem_in_dir};

const SERVICE_PATH: &str = "/etc/systemd/system/rcore-server.service";

const C_RESET: &str = "\x1b[0m";
const C_GREEN: &str = "\x1b[32m";
const C_RED: &str = "\x1b[31m";
const C_YELLOW: &str = "\x1b[33m";
const C_CYAN: &str = "\x1b[36m";
const C_BOLD: &str = "\x1b[1m";

fn prompt_line(msg: &str) -> Result<String> {
    print!("{msg}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn pause_enter() {
    let _ = prompt_line("\nPress Enter to return to menu...");
}

fn service_exists() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(SERVICE_PATH).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn service_status_label() -> (String, String) {
    #[cfg(target_os = "linux")]
    {
        if !service_exists() {
            return (
                format!("{C_YELLOW}not installed{C_RESET}"),
                format!("{C_YELLOW}disabled{C_RESET}"),
            );
        }
        let active = Command::new("systemctl")
            .args(["is-active", "rcore-server"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "unknown".into());
        let enabled = Command::new("systemctl")
            .args(["is-enabled", "rcore-server"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "disabled".into());

        let act_col = if active == "active" {
            format!("{C_GREEN}active (running){C_RESET}")
        } else {
            format!("{C_RED}{active}{C_RESET}")
        };
        let en_col = if enabled == "enabled" {
            format!("{C_GREEN}enabled{C_RESET}")
        } else {
            format!("{C_YELLOW}{enabled}{C_RESET}")
        };
        (act_col, en_col)
    }
    #[cfg(not(target_os = "linux"))]
    {
        ("n/a".into(), "n/a".into())
    }
}

fn stop_service_if_installed() {
    #[cfg(target_os = "linux")]
    if service_exists() {
        let _ = Command::new("systemctl")
            .args(["stop", "rcore-server"])
            .status();
    }
}

fn restart_service_verified() -> String {
    #[cfg(target_os = "linux")]
    {
        if !service_exists() {
            return "not-installed".into();
        }
        let _ = Command::new("systemctl")
            .args(["reset-failed", "rcore-server"])
            .status();
        let res = Command::new("systemctl")
            .args(["restart", "rcore-server"])
            .status();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let state = Command::new("systemctl")
            .args(["is-active", "rcore-server"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inactive".into());
        if res.map(|s| !s.success()).unwrap_or(true) || state != "active" {
            eprintln!("{C_RED}Service restart check failed (state: {state}):{C_RESET}");
            let _ = Command::new("systemctl")
                .args(["status", "rcore-server", "--no-pager", "-n", "12"])
                .status();
        }
        state
    }
    #[cfg(not(target_os = "linux"))]
    {
        "n/a".into()
    }
}

fn format_panel_url(data_dir: &Path) -> String {
    if let Ok((store, _)) = Store::load_or_init(data_dir) {
        let s = store.snapshot();
        let scheme = if s.panel.tls_enabled { "https" } else { "http" };
        let host = if s.panel.public_host.trim().is_empty() {
            "<SERVER_IP>".to_string()
        } else {
            s.panel.public_host.trim().to_string()
        };
        let bp = if s.panel.base_path.trim().is_empty() {
            "/".to_string()
        } else {
            s.panel.base_path.clone()
        };
        format!("{scheme}://{host}:{}{bp}", s.panel.port)
    } else {
        "<uninitialized>".into()
    }
}

/// Bind a domain and SSL certificate to the Panel and (optionally) all TLS & Hysteria2 inbounds.
pub fn cmd_bind_domain(
    data_dir: &Path,
    domain: String,
    cert_path: Option<String>,
    key_path: Option<String>,
    self_signed: bool,
    disable_tls: bool,
    apply_inbounds: bool,
) -> Result<()> {
    let domain = domain.trim().to_string();
    if domain.is_empty() && !disable_tls {
        bail!("domain name is required");
    }

    stop_service_if_installed();
    let (store, _) = Store::load_or_init(data_dir)?;

    let (final_cert, final_key, tls_enabled) = if disable_tls {
        (String::new(), String::new(), false)
    } else if self_signed {
        let (c, k) = write_self_signed_pem_in_dir(data_dir, &domain)?;
        (
            c.to_string_lossy().to_string(),
            k.to_string_lossy().to_string(),
            true,
        )
    } else {
        let c = cert_path.unwrap_or_default().trim().to_string();
        let k = key_path.unwrap_or_default().trim().to_string();
        if c.is_empty() || k.is_empty() {
            // Try standard Let's Encrypt path automatically if present
            let le_c = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
            let le_k = format!("/etc/letsencrypt/live/{domain}/privkey.pem");
            if Path::new(&le_c).exists() && Path::new(&le_k).exists() {
                validate_pem_pair(&le_c, &le_k)?;
                (le_c, le_k, true)
            } else {
                bail!("provide --cert and --key PEM paths, or pass --self-signed");
            }
        } else {
            validate_pem_pair(&c, &k)?;
            (c, k, true)
        }
    };

    let mut updated_inbounds = 0usize;
    let (url, port, base) = store.mutate(|s| {
        if !domain.is_empty() {
            s.panel.public_host = domain.clone();
        }
        s.panel.tls_enabled = tls_enabled;
        s.panel.cert_path = final_cert.clone();
        s.panel.key_path = final_key.clone();
        let scheme = if tls_enabled { "https" } else { "http" };
        let host = if !domain.is_empty() {
            domain.clone()
        } else {
            s.panel.public_host.clone()
        };
        if !host.is_empty() {
            s.panel.sub_base_url = format!("{scheme}://{host}:{}", s.panel.port);
        }

        if apply_inbounds && !domain.is_empty() {
            for inb in &mut s.inbounds {
                if inb.security == Security::Tls || inb.protocol == Protocol::Hysteria2 {
                    inb.tls.sni = domain.clone();
                    inb.tls.cert_path = final_cert.clone();
                    inb.tls.key_path = final_key.clone();
                    updated_inbounds += 1;
                }
            }
        }
        (
            format!(
                "{scheme}://{}:{}{}",
                if host.is_empty() { "<SERVER_IP>" } else { &host },
                s.panel.port,
                s.panel.base_path
            ),
            s.panel.port,
            s.panel.base_path.clone(),
        )
    })?;

    let svc = restart_service_verified();
    println!("\n{C_GREEN}Domain & SSL configuration updated!{C_RESET}");
    println!("  Panel URL        : {url}");
    println!("  HTTPS Enabled    : {tls_enabled}");
    if tls_enabled {
        println!("  Cert PEM         : {final_cert}");
        println!("  Key PEM          : {final_key}");
    }
    println!("  Updated Inbounds : {updated_inbounds} (TLS / Hysteria2)");
    println!("  Panel Port/Path  : :{port}{base}");
    println!("  Service          : {svc}");
    Ok(())
}

/// Launch the interactive `x-ui`-style Management Menu.
pub fn run_menu(data_dir: &Path) -> Result<()> {
    loop {
        let (status_str, auto_str) = service_status_label();
        let panel_url = format_panel_url(data_dir);

        println!("\n{C_CYAN}{C_BOLD}========================================================{C_RESET}");
        println!(
            "{C_CYAN}{C_BOLD}   rcore-server Management Menu  (v{}){C_RESET}",
            env!("CARGO_PKG_VERSION")
        );
        println!("{C_CYAN}========================================================{C_RESET}");
        println!("  Status     : {status_str}   Auto-Start: {auto_str}");
        println!("  Panel URL  : {C_CYAN}{panel_url}{C_RESET}");
        println!("  Data Dir   : {}", data_dir.display());
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");
        println!("  {C_GREEN}0.{C_RESET}  Exit");
        println!("  {C_GREEN}1.{C_RESET}  Install / Reinstall rcore-server Service");
        println!("  {C_GREEN}2.{C_RESET}  View Server & Inbound Summary");
        println!("  {C_GREEN}3.{C_RESET}  Uninstall rcore-server");
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");
        println!("  {C_GREEN}4.{C_RESET}  Reset Admin Username & Password");
        println!("  {C_GREEN}5.{C_RESET}  Change Panel Secret Base Path");
        println!("  {C_GREEN}6.{C_RESET}  Change Panel Port");
        println!("  {C_GREEN}7.{C_RESET}  View Current Panel Settings");
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");
        println!("  {C_GREEN}8.{C_RESET}  Start rcore-server");
        println!("  {C_GREEN}9.{C_RESET}  Stop rcore-server");
        println!("  {C_GREEN}10.{C_RESET} Restart rcore-server");
        println!("  {C_GREEN}11.{C_RESET} Check Service Status");
        println!("  {C_GREEN}12.{C_RESET} View Live Logs (Ctrl+C to stop)");
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");
        println!("  {C_GREEN}13.{C_RESET} Enable Auto-Start on Boot");
        println!("  {C_GREEN}14.{C_RESET} Disable Auto-Start on Boot");
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");
        println!("  {C_GREEN}15.{C_RESET} Bind Domain & SSL Certificate (Panel + Inbounds)");
        println!("  {C_GREEN}16.{C_RESET} Disable Panel HTTPS (Revert to HTTP)");
        println!("  {C_GREEN}17.{C_RESET} Generate Keys (REALITY X25519 / UUID / SS-2022)");
        println!("  {C_GREEN}18.{C_RESET} Backup state.json");
        println!("{C_CYAN}--------------------------------------------------------{C_RESET}");

        let choice = prompt_line("Please enter your selection [0-18]: ")?;
        match choice.as_str() {
            "0" | "q" | "exit" => {
                println!("Bye!");
                return Ok(());
            }
            "1" => {
                let port_s = prompt_line("Panel port [Enter for 2053]: ")?;
                let port = port_s.parse::<u16>().ok();
                let host_s = prompt_line("Public domain/IP [Enter to skip]: ")?;
                let host = if host_s.is_empty() { None } else { Some(host_s) };
                let u_s = prompt_line("Admin username [Enter for admin/existing]: ")?;
                let u = if u_s.is_empty() { None } else { Some(u_s) };
                let p_s = prompt_line("Admin password [Enter for random/existing]: ")?;
                let p = if p_s.is_empty() { None } else { Some(p_s) };
                if let Err(e) = install::cmd_install(data_dir, port, host, u, p) {
                    eprintln!("{C_RED}Error: {e:#}{C_RESET}");
                }
                pause_enter();
            }
            "2" | "7" => {
                match Store::load_or_init(data_dir) {
                    Ok((store, _)) => {
                        let s = store.snapshot();
                        let scheme = if s.panel.tls_enabled { "https" } else { "http" };
                        let host = if s.panel.public_host.is_empty() {
                            "<SERVER_IP>"
                        } else {
                            &s.panel.public_host
                        };
                        println!("\n{C_BOLD}Current rcore-server Settings:{C_RESET}");
                        println!("  Panel URL      : {scheme}://{host}:{}{}", s.panel.port, s.panel.base_path);
                        println!("  Listen Bind    : {}:{}", s.panel.bind, s.panel.port);
                        println!("  HTTPS Enabled  : {}", s.panel.tls_enabled);
                        if !s.panel.cert_path.is_empty() {
                            println!("  Cert Path      : {}", s.panel.cert_path);
                            println!("  Key Path       : {}", s.panel.key_path);
                        }
                        println!("  Public Domain  : {}", if s.panel.public_host.is_empty() { "(auto)" } else { &s.panel.public_host });
                        println!("  Sub Base URL   : {}", if s.panel.sub_base_url.is_empty() { "(auto)" } else { &s.panel.sub_base_url });
                        println!("  Admin Username : {}", s.panel.username);
                        println!("  Inbounds       : {} total ({} enabled)", s.inbounds.len(), s.inbounds.iter().filter(|i| i.enabled).count());
                        println!("  Users          : {}", s.users.len());
                    }
                    Err(e) => eprintln!("{C_RED}Error loading state: {e:#}{C_RESET}"),
                }
                pause_enter();
            }
            "3" => {
                let confirm = prompt_line("Uninstall rcore-server? [y/N]: ")?;
                if confirm.eq_ignore_ascii_case("y") {
                    let purge_s = prompt_line("Also delete /var/lib/rcore-server data? [y/N]: ")?;
                    let purge = purge_s.eq_ignore_ascii_case("y");
                    if let Err(e) = install::cmd_uninstall(data_dir, purge) {
                        eprintln!("{C_RED}Error: {e:#}{C_RESET}");
                    }
                }
                pause_enter();
            }
            "4" => {
                let u_s = prompt_line("New admin username [Enter to keep current]: ")?;
                let p_s = prompt_line("New admin password [Enter to generate random]: ")?;
                let u = if u_s.is_empty() { None } else { Some(u_s) };
                let p = if p_s.is_empty() { None } else { Some(p_s) };
                if let Err(e) = install::cmd_reset_admin(data_dir, u, p) {
                    eprintln!("{C_RED}Error: {e:#}{C_RESET}");
                }
                pause_enter();
            }
            "5" => {
                let bp = prompt_line("New panel base path (e.g. /my-panel, or Enter for random): ")?;
                let new_bp = if bp.is_empty() {
                    format!("/p-{}", generate_random_alnum(10).to_lowercase())
                } else if bp.starts_with('/') {
                    bp
                } else {
                    format!("/{bp}")
                };
                stop_service_if_installed();
                match Store::load_or_init(data_dir).and_then(|(st, _)| {
                    st.mutate(|s| s.panel.base_path = new_bp.clone())
                }) {
                    Ok(_) => {
                        let svc = restart_service_verified();
                        println!("{C_GREEN}Base path updated to '{new_bp}' (service: {svc}){C_RESET}");
                    }
                    Err(e) => eprintln!("{C_RED}Error: {e:#}{C_RESET}"),
                }
                pause_enter();
            }
            "6" => {
                let port_s = prompt_line("New panel port (1-65535): ")?;
                match port_s.parse::<u16>() {
                    Ok(p) if p > 0 => {
                        stop_service_if_installed();
                        match Store::load_or_init(data_dir).and_then(|(st, _)| {
                            st.mutate(|s| {
                                s.panel.port = p;
                                if !s.panel.public_host.is_empty() {
                                    let sc = if s.panel.tls_enabled { "https" } else { "http" };
                                    s.panel.sub_base_url =
                                        format!("{sc}://{}:{p}", s.panel.public_host);
                                }
                            })
                        }) {
                            Ok(_) => {
                                let svc = restart_service_verified();
                                println!("{C_GREEN}Panel port updated to {p} (service: {svc}){C_RESET}");
                            }
                            Err(e) => eprintln!("{C_RED}Error: {e:#}{C_RESET}"),
                        }
                    }
                    _ => println!("{C_RED}Invalid port number.{C_RESET}"),
                }
                pause_enter();
            }
            "8" => {
                let _ = Command::new("systemctl")
                    .args(["reset-failed", "rcore-server"])
                    .status();
                let _ = Command::new("systemctl")
                    .args(["start", "rcore-server"])
                    .status();
                println!("Started rcore-server.");
                pause_enter();
            }
            "9" => {
                let _ = Command::new("systemctl")
                    .args(["stop", "rcore-server"])
                    .status();
                println!("Stopped rcore-server.");
                pause_enter();
            }
            "10" => {
                let svc = restart_service_verified();
                println!("Restarted rcore-server (status: {svc}).");
                pause_enter();
            }
            "11" => {
                let _ = Command::new("systemctl")
                    .args(["status", "rcore-server", "--no-pager", "-n", "20"])
                    .status();
                pause_enter();
            }
            "12" => {
                println!("Showing live logs (press Ctrl+C to exit logs)...");
                let _ = Command::new("journalctl")
                    .args(["-u", "rcore-server", "-f", "-n", "50"])
                    .status();
            }
            "13" => {
                let _ = Command::new("systemctl")
                    .args(["enable", "rcore-server"])
                    .status();
                println!("{C_GREEN}Auto-start enabled.{C_RESET}");
                pause_enter();
            }
            "14" => {
                let _ = Command::new("systemctl")
                    .args(["disable", "rcore-server"])
                    .status();
                println!("{C_YELLOW}Auto-start disabled.{C_RESET}");
                pause_enter();
            }
            "15" => {
                menu_bind_domain(data_dir)?;
                pause_enter();
            }
            "16" => {
                if let Err(e) = cmd_bind_domain(data_dir, String::new(), None, None, false, true, false) {
                    eprintln!("{C_RED}Error: {e:#}{C_RESET}");
                }
                pause_enter();
            }
            "17" => {
                let (priv_k, pub_k) = generate_reality_keypair();
                let sid = generate_short_id();
                let uuid = uuid::Uuid::new_v4();
                let ss128 = generate_ss2022_key("2022-blake3-aes-128-gcm");
                let ss256 = generate_ss2022_key("2022-blake3-aes-256-gcm");
                println!("\n{C_BOLD}Generated Cryptographic Keys:{C_RESET}");
                println!("  REALITY Private Key : {priv_k}");
                println!("  REALITY Public Key  : {pub_k}");
                println!("  REALITY Short ID    : {sid}");
                println!("  UUID                : {uuid}");
                println!("  SS-2022 128-bit Key : {ss128}");
                println!("  SS-2022 256-bit Key : {ss256}");
                pause_enter();
            }
            "18" => {
                let src = data_dir.join("state.json");
                let bak_dir = data_dir.join("backups");
                let _ = fs::create_dir_all(&bak_dir);
                let dst = bak_dir.join(format!("state-{}.json", now_secs()));
                match fs::copy(&src, &dst) {
                    Ok(_) => println!("{C_GREEN}Backup saved to {}{C_RESET}", dst.display()),
                    Err(e) => eprintln!("{C_RED}Backup failed: {e}{C_RESET}"),
                }
                pause_enter();
            }
            _ => {
                println!("{C_RED}Invalid option, please choose 0-18.{C_RESET}");
            }
        }
    }
}

fn menu_bind_domain(data_dir: &Path) -> Result<()> {
    println!("\n{C_BOLD}Bind Domain & SSL Certificate (Panel + Inbounds){C_RESET}");
    let domain = prompt_line("Enter your domain (e.g. vpn.example.com): ")?;
    if domain.is_empty() {
        println!("{C_YELLOW}Cancelled (empty domain).{C_RESET}");
        return Ok(());
    }
    println!("Choose certificate source:");
    println!("  1. Existing PEM cert & key paths (e.g. Let's Encrypt / acme.sh / Cloudflare Origin)");
    println!("  2. Auto-generate pure-Rust Self-Signed PEM cert for {domain}");
    println!("  3. Issue free Let's Encrypt cert via certbot (requires port 80 free & DNS pointing here)");
    let mode = prompt_line("Select [1-3]: ")?;

    let apply_s = prompt_line("Also bind this domain & cert to all TLS & Hysteria2 inbounds? [Y/n]: ")?;
    let apply_inbounds = !apply_s.eq_ignore_ascii_case("n");

    match mode.as_str() {
        "1" => {
            let default_cert = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
            let default_key = format!("/etc/letsencrypt/live/{domain}/privkey.pem");
            let c = prompt_line(&format!("Certificate PEM path [{default_cert}]: "))?;
            let k = prompt_line(&format!("Private Key PEM path [{default_key}]: "))?;
            let cert = if c.is_empty() { default_cert } else { c };
            let key = if k.is_empty() { default_key } else { k };
            if let Err(e) =
                cmd_bind_domain(data_dir, domain, Some(cert), Some(key), false, false, apply_inbounds)
            {
                eprintln!("{C_RED}Error: {e:#}{C_RESET}");
            }
        }
        "2" => {
            if let Err(e) =
                cmd_bind_domain(data_dir, domain, None, None, true, false, apply_inbounds)
            {
                eprintln!("{C_RED}Error: {e:#}{C_RESET}");
            }
        }
        "3" => {
            let email = prompt_line("Email for Let's Encrypt notifications (or Enter for --register-unsafely-without-email): ")?;
            println!("Running certbot standalone HTTP-01 for {domain}...");
            let mut cmd = Command::new("certbot");
            cmd.args(["certonly", "--standalone", "-d", &domain, "--non-interactive", "--agree-tos"]);
            if email.is_empty() {
                cmd.arg("--register-unsafely-without-email");
            } else {
                cmd.args(["-m", &email]);
            }
            match cmd.status() {
                Ok(st) if st.success() => {
                    let cert = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
                    let key = format!("/etc/letsencrypt/live/{domain}/privkey.pem");
                    if let Err(e) = cmd_bind_domain(
                        data_dir,
                        domain,
                        Some(cert),
                        Some(key),
                        false,
                        false,
                        apply_inbounds,
                    ) {
                        eprintln!("{C_RED}Cert issued, but binding failed: {e:#}{C_RESET}");
                    }
                }
                Ok(_) => {
                    eprintln!("{C_RED}certbot failed. Make sure DNS A/AAAA points to this server and port 80 is free.{C_RESET}");
                }
                Err(_) => {
                    eprintln!("{C_RED}certbot is not installed. Install with: sudo apt install -y certbot{C_RESET}");
                }
            }
        }
        _ => println!("{C_YELLOW}Cancelled.{C_RESET}"),
    }
    Ok(())
}

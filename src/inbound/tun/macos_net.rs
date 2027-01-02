//! macOS routing, `utun` interface configuration, and System DNS hijack with RAII cleanup
//! and crash recovery — zero external dependencies beyond built-in macOS system utilities
//! (`/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/networksetup`, `/usr/bin/dscacheutil`).

#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::inbound::tun::stack::peer_ip4;
use crate::{log_debug, log_info, log_warn};

const DNS_BACKUP_PATH: &str = "/tmp/rcore-macos-dns.json";

#[derive(Debug, Clone)]
pub struct DefaultRoute {
    pub oif: u32,
    pub iface_name: String,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[derive(Debug, Clone)]
pub struct RouteScan {
    pub default: Option<DefaultRoute>,
    pub total_main_routes: usize,
    pub family_name: &'static str,
    pub seen_routes: Vec<String>,
}

fn run_cmd_capture(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {bin} {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{bin} {:?} failed: {}", args, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_cmd_quiet(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ifname_to_index(name: &str) -> u32 {
    std::ffi::CString::new(name)
        .ok()
        .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
        .unwrap_or(0)
}

fn parse_route_get(output: &str, is_v6: bool) -> Option<DefaultRoute> {
    let mut gateway: Option<IpAddr> = None;
    let mut iface = String::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let gw_str = rest.trim().split('%').next().unwrap_or("").trim();
            if let Ok(ip) = gw_str.parse::<IpAddr>() {
                if ip.is_ipv6() == is_v6 {
                    gateway = Some(ip);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface = rest.trim().to_string();
        }
    }

    if iface.is_empty() || iface.starts_with("utun") {
        return None;
    }
    let oif = ifname_to_index(&iface);
    Some(DefaultRoute {
        oif,
        iface_name: iface,
        gateway,
        metric: 0,
    })
}

pub fn detect_default_route() -> Result<RouteScan> {
    let text = run_cmd_capture("/sbin/route", &["-n", "get", "default"]).unwrap_or_default();
    let default = parse_route_get(&text, false);
    let seen = default
        .as_ref()
        .map(|d| vec![format!("default via {:?} dev {}", d.gateway, d.iface_name)])
        .unwrap_or_default();
    Ok(RouteScan {
        total_main_routes: usize::from(default.is_some()),
        default,
        family_name: "IPv4",
        seen_routes: seen,
    })
}

pub fn detect_default_route6() -> Result<RouteScan> {
    let text =
        run_cmd_capture("/sbin/route", &["-n", "get", "-inet6", "default"]).unwrap_or_default();
    let default = parse_route_get(&text, true);
    let seen = default
        .as_ref()
        .map(|d| vec![format!("default via {:?} dev {}", d.gateway, d.iface_name)])
        .unwrap_or_default();
    Ok(RouteScan {
        total_main_routes: usize::from(default.is_some()),
        default,
        family_name: "IPv6",
        seen_routes: seen,
    })
}

/// Configure IPv4 point-to-point address + optional IPv6 address + MTU on a macOS `utunN`.
/// Returns `true` if IPv6 address assignment succeeded.
pub fn configure_tun_interface(
    iface: &str,
    addr4: Ipv4Addr,
    _prefix4: u8,
    addr6: Ipv6Addr,
    prefix6: u8,
    mtu: u16,
) -> Result<bool> {
    let peer4 = peer_ip4(addr4);
    let a4 = addr4.to_string();
    let p4 = peer4.to_string();
    let mtu_s = mtu.to_string();
    run_cmd_capture(
        "/sbin/ifconfig",
        &[iface, "inet", &a4, &p4, "mtu", &mtu_s, "up"],
    )
    .with_context(|| format!("configuring IPv4 on macOS {iface}"))?;

    let a6_cidr = format!("{addr6}/{prefix6}");
    let ipv6_ok = run_cmd_quiet("/sbin/ifconfig", &[iface, "inet6", &a6_cidr, "up"]);
    if !ipv6_ok {
        log_debug!("tun/macos", "IPv6 address {a6_cidr} could not be assigned on {iface}; continuing IPv4-only");
    }
    Ok(ipv6_ok)
}

#[derive(Debug, Clone)]
struct InstalledRoute {
    is_v6: bool,
    is_host: bool,
    dest: String,
}

/// RAII guard for macOS split `/1` TUN routes and proxy server `/32`/`/128` bypass routes.
pub struct RouteGuard {
    tun_iface: String,
    installed: Vec<InstalledRoute>,
}

impl RouteGuard {
    fn add_bypass_ip(
        ip: IpAddr,
        def4: Option<&DefaultRoute>,
        def6: Option<&DefaultRoute>,
    ) -> Option<InstalledRoute> {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_unspecified() {
                    return None;
                }
                let def = def4?;
                let dst = v4.to_string();
                let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-host", &dst]);
                let ok = if let Some(IpAddr::V4(gw)) = def.gateway {
                    let gws = gw.to_string();
                    run_cmd_quiet("/sbin/route", &["-n", "add", "-host", &dst, &gws])
                } else {
                    run_cmd_quiet(
                        "/sbin/route",
                        &["-n", "add", "-host", &dst, "-interface", &def.iface_name],
                    )
                };
                ok.then_some(InstalledRoute {
                    is_v6: false,
                    is_host: true,
                    dest: dst,
                })
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    return None;
                }
                let def = def6?;
                let dst = v6.to_string();
                let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-inet6", "-host", &dst]);
                let ok = if let Some(IpAddr::V6(gw)) = def.gateway {
                    let gws = if gw.segments()[0] & 0xffc0 == 0xfe80 {
                        format!("{gw}%{}", def.iface_name)
                    } else {
                        gw.to_string()
                    };
                    run_cmd_quiet(
                        "/sbin/route",
                        &["-n", "add", "-inet6", "-host", &dst, &gws],
                    )
                } else {
                    run_cmd_quiet(
                        "/sbin/route",
                        &[
                            "-n",
                            "add",
                            "-inet6",
                            "-host",
                            &dst,
                            "-interface",
                            &def.iface_name,
                        ],
                    )
                };
                ok.then_some(InstalledRoute {
                    is_v6: true,
                    is_host: true,
                    dest: dst,
                })
            }
        }
    }

    pub fn install(
        tun_iface: &str,
        _addr4: Ipv4Addr,
        active_ip6: Option<Ipv6Addr>,
        default4: Option<&DefaultRoute>,
        default6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<Self> {
        let mut guard = Self {
            tun_iface: tun_iface.to_string(),
            installed: Vec::new(),
        };

        // 1. Install bypass routes for proxy servers & DNS tunnel resolvers via physical WAN
        for &ip in bypass_ips {
            if let Some(r) = Self::add_bypass_ip(ip, default4, default6) {
                guard.installed.push(r);
            }
        }

        // 2. Install split /1 IPv4 catch-all routes pointing into utunN
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-net", net]);
            run_cmd_capture("/sbin/route", &["-n", "add", "-net", net, "-interface", tun_iface])
                .with_context(|| format!("installing IPv4 TUN route {net} -> {tun_iface}"))?;
            guard.installed.push(InstalledRoute {
                is_v6: false,
                is_host: false,
                dest: net.to_string(),
            });
        }

        // 3. Install split /1 IPv6 catch-all routes if IPv6 is active on utunN
        if active_ip6.is_some() {
            for net in ["::/1", "8000::/1"] {
                let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-inet6", "-net", net]);
                if run_cmd_quiet(
                    "/sbin/route",
                    &["-n", "add", "-inet6", "-net", net, "-interface", tun_iface],
                ) {
                    guard.installed.push(InstalledRoute {
                        is_v6: true,
                        is_host: false,
                        dest: net.to_string(),
                    });
                }
            }
        }

        Ok(guard)
    }

    pub fn refresh_bypass_routes(
        &mut self,
        default4: Option<&DefaultRoute>,
        default6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<usize> {
        let mut count = 0usize;
        for &ip in bypass_ips {
            if let Some(r) = Self::add_bypass_ip(ip, default4, default6) {
                if !self
                    .installed
                    .iter()
                    .any(|x| x.is_v6 == r.is_v6 && x.is_host == r.is_host && x.dest == r.dest)
                {
                    self.installed.push(r);
                }
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn restore(&mut self) {
        let routes = std::mem::take(&mut self.installed);
        for r in routes.into_iter().rev() {
            if r.is_v6 {
                if r.is_host {
                    let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-inet6", "-host", &r.dest]);
                } else {
                    let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-inet6", "-net", &r.dest]);
                }
            } else if r.is_host {
                let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-host", &r.dest]);
            } else {
                let _ = run_cmd_quiet("/sbin/route", &["-n", "delete", "-net", &r.dest]);
            }
        }
        let _ = run_cmd_quiet("/sbin/ifconfig", &[&self.tun_iface, "down"]);
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

// ============================================================================
// macOS System DNS Hijack & Crash Recovery (`networksetup` + `mDNSResponder`)
// ============================================================================

#[derive(Serialize, Deserialize)]
struct MacOsDnsBackup {
    /// Map of macOS network service name -> previous DNS servers (empty = DHCP "Empty").
    services: HashMap<String, Vec<String>>,
}

fn list_active_network_services() -> Vec<String> {
    let Ok(out) = run_cmd_capture("/usr/sbin/networksetup", &["-listallnetworkservices"]) else {
        return Vec::new();
    };
    out.lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(String::from)
        .collect()
}

fn get_service_dns(service: &str) -> Vec<String> {
    let Ok(out) = run_cmd_capture("/usr/sbin/networksetup", &["-getdnsservers", service]) else {
        return Vec::new();
    };
    if out.contains("There aren't any DNS Servers") {
        return Vec::new();
    }
    out.lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(String::from)
        .collect()
}

fn set_service_dns(service: &str, servers: &[String]) {
    let mut args: Vec<&str> = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        for s in servers {
            args.push(s.as_str());
        }
    }
    let _ = run_cmd_quiet("/usr/sbin/networksetup", &args);
}

pub fn flush_dns_cache() {
    let _ = run_cmd_quiet("/usr/bin/dscacheutil", &["-flushcache"]);
    let _ = run_cmd_quiet("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
}

pub fn recover_stale_dns() {
    let path = Path::new(DNS_BACKUP_PATH);
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    if let Ok(backup) = serde_json::from_str::<MacOsDnsBackup>(&text) {
        for (svc, servers) in &backup.services {
            set_service_dns(svc, servers);
        }
        flush_dns_cache();
        log_warn!(
            "tun/dns",
            "recovered stale macOS DNS configuration across {} service(s) from previous unclean exit",
            backup.services.len()
        );
    }
    let _ = std::fs::remove_file(path);
}

pub struct MacOsDnsGuard {
    backup: Option<MacOsDnsBackup>,
}

impl MacOsDnsGuard {
    pub fn install(dns4: Ipv4Addr, dns6: Option<Ipv6Addr>) -> Result<Self> {
        recover_stale_dns();

        let services = list_active_network_services();
        if services.is_empty() {
            bail!("no active macOS network services found via networksetup");
        }

        let mut saved = HashMap::new();
        let mut target_dns = vec![dns4.to_string()];
        if let Some(ip6) = dns6 {
            target_dns.push(ip6.to_string());
        }

        for svc in &services {
            let prev = get_service_dns(svc);
            saved.insert(svc.clone(), prev);
        }

        let backup = MacOsDnsBackup { services: saved };
        if let Ok(json) = serde_json::to_string_pretty(&backup) {
            let _ = std::fs::write(DNS_BACKUP_PATH, json);
        }

        for svc in &services {
            set_service_dns(svc, &target_dns);
        }
        flush_dns_cache();
        log_info!(
            "tun/dns",
            "configured macOS DNS ({:?}) across {} network service(s)",
            target_dns,
            services.len()
        );

        Ok(Self {
            backup: Some(backup),
        })
    }

    pub fn restore(&mut self) {
        let Some(backup) = self.backup.take() else {
            return;
        };
        for (svc, servers) in &backup.services {
            set_service_dns(svc, servers);
        }
        let _ = std::fs::remove_file(DNS_BACKUP_PATH);
        flush_dns_cache();
    }
}

impl Drop for MacOsDnsGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

//! Complete pure-Rust dual-stack (IPv4 + IPv6) system tunnel (TUN) inbound
//! for **Linux** (`/dev/net/tun` + `rtnetlink`), **macOS** (`utun` + BSD routes +
//! `networksetup` DNS), and **Windows** (`wintun.dll` + Win32 IP Helper API),
//! sharing one pure-Rust `smoltcp` TCP/IP stack and anti-poisoning DNS-over-TCP hijack.

#[cfg(target_os = "linux")]
pub mod device;
pub mod dns;
#[cfg(target_os = "macos")]
pub mod macos_device;
#[cfg(target_os = "macos")]
pub mod macos_net;
#[cfg(target_os = "linux")]
pub mod netlink;
pub mod stack;
#[cfg(windows)]
pub mod win_device;
#[cfg(windows)]
pub mod win_net;

#[cfg(target_os = "linux")]
pub use netlink as net;
#[cfg(target_os = "macos")]
pub use macos_net as net;
#[cfg(windows)]
pub use win_net as net;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{mpsc, watch, Mutex};

use crate::config::DnsConfig;
use crate::log::format_error_chain;
use crate::router::Router;
use crate::{log_error, log_info, log_warn};
use stack::{peer_ip4, peer_ip6, StackConfig};

pub struct TunOptions {
    pub interface_name: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub address6: Ipv6Addr,
    pub prefix6: u8,
    pub mtu: u16,
    pub auto_route: bool,
    pub hijack_dns: bool,
    pub dns_servers: Vec<SocketAddr>,
    pub dns_cfg: DnsConfig,
}

#[cfg(target_os = "linux")]
pub async fn serve(
    opts: TunOptions,
    router: Arc<Router>,
    default_route4: Option<netlink::DefaultRoute>,
    default_route6: Option<netlink::DefaultRoute>,
    bypass_ips: Vec<IpAddr>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    use device::TunDevice;
    use dns::ResolvConfGuard;
    use netlink::{
        configure_tun_interface, detect_default_route, detect_default_route6, RouteGuard,
    };

    let tun = Arc::new(TunDevice::open(&opts.interface_name)?);
    let ipv6_ok = configure_tun_interface(
        tun.ifindex,
        opts.address,
        opts.prefix,
        opts.address6,
        opts.prefix6,
        opts.mtu,
    )?;

    let active_ip6 = ipv6_ok.then_some(opts.address6);
    let route_guard = if opts.auto_route {
        let g = RouteGuard::install(
            tun.ifindex,
            opts.address,
            active_ip6,
            default_route4.as_ref(),
            default_route6.as_ref(),
            &bypass_ips,
        )?;
        log_info!(
            "tun",
            "interface {} UP ({}/{}{}, mtu {}), auto-route active (bypass: {:?})",
            tun.name,
            opts.address,
            opts.prefix,
            if ipv6_ok {
                format!(", {}/{}", opts.address6, opts.prefix6)
            } else {
                String::new()
            },
            opts.mtu,
            bypass_ips
        );
        Some(Arc::new(Mutex::new(g)))
    } else {
        log_info!(
            "tun",
            "interface {} UP ({}/{}, mtu {}), manual routing mode",
            tun.name, opts.address, opts.prefix, opts.mtu
        );
        None
    };

    // WAN watchdog: if a physical interface (e.g. USB Ethernet) resets and comes
    // back with a new ifindex, automatically reinstall /32 bypass routes!
    let watchdog = if let Some(ref rg) = route_guard {
        let rg = rg.clone();
        let bips = bypass_ips.clone();
        let mut last_oif4 = default_route4.as_ref().map(|d| (d.oif, d.gateway));
        let mut last_oif6 = default_route6.as_ref().map(|d| (d.oif, d.gateway));
        let mut sd_wd = shutdown.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_wd.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
                let cur4 = detect_default_route().ok().and_then(|s| s.default);
                let cur6 = detect_default_route6().ok().and_then(|s| s.default);
                let sig4 = cur4.as_ref().map(|d| (d.oif, d.gateway));
                let sig6 = cur6.as_ref().map(|d| (d.oif, d.gateway));

                if sig4 != last_oif4 || sig6 != last_oif6 {
                    if let Some(ref d) = cur4 {
                        log_warn!(
                            "tun/netlink",
                            "WAN IPv4 route changed -> iface={} (ifindex={}, gw={:?}); refreshing bypass routes",
                            d.iface_name,
                            d.oif,
                            d.gateway
                        );
                    } else if last_oif4.is_some() {
                        log_warn!(
                            "tun/netlink",
                            "WAN IPv4 default route disappeared (physical interface down/resetting); waiting for reconnect..."
                        );
                    }
                    if cur4.is_some() || cur6.is_some() {
                        let mut g = rg.lock().await;
                        match g.refresh_bypass_routes(cur4.as_ref(), cur6.as_ref(), &bips) {
                            Ok(n) if n > 0 => {
                                log_info!("tun/netlink", "reinstalled {n} proxy bypass route(s) after WAN recovery");
                            }
                            Ok(_) => {}
                            Err(e) => {
                                log_error!("tun/netlink", "failed to refresh bypass routes: {}", format_error_chain(&e));
                            }
                        }
                    }
                    last_oif4 = sig4;
                    last_oif6 = sig6;
                }
            }
        }))
    } else {
        None
    };

    let mut dns_guard = if opts.auto_route && opts.hijack_dns {
        let gw4 = peer_ip4(opts.address);
        let gw6 = active_ip6.map(peer_ip6);
        match ResolvConfGuard::install(gw4, gw6) {
            Ok(g) => {
                log_info!(
                    "tun/dns",
                    "DNS hijack active (/etc/resolv.conf -> {gw4}{} -> {:?} via proxy TCP)",
                    gw6.map(|v| format!(", {v}")).unwrap_or_default(),
                    opts.dns_servers
                );
                Some(g)
            }
            Err(e) => {
                log_warn!(
                    "tun/dns",
                    "could not update /etc/resolv.conf (DNS hijack still listens on {gw4}:53): {}",
                    format_error_chain(&e)
                );
                None
            }
        }
    } else {
        None
    };

    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(512);

    let stack_sd = shutdown.clone();
    let stack_cfg = StackConfig {
        mtu: opts.mtu as usize,
        tun_ip4: opts.address,
        tun_prefix4: opts.prefix,
        tun_ip6: active_ip6.map(|ip6| (ip6, opts.prefix6)),
        hijack_dns: opts.hijack_dns,
        dns_servers: opts.dns_servers,
        dns_cfg: opts.dns_cfg,
    };
    let stack_task = tokio::spawn(stack::run_stack(rx_rx, tx_tx, stack_cfg, router, stack_sd));

    let tun_r = tun.clone();
    let mut sd_r = shutdown.clone();
    let mtu = opts.mtu as usize;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; mtu + 64];
        loop {
            tokio::select! {
                _ = sd_r.changed() => break,
                res = tun_r.read_packet(&mut buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            if rx_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            log_error!("tun/dev", "read error on {}: {e}", tun_r.name);
                            break;
                        }
                    }
                }
            }
        }
    });

    let tun_w = tun.clone();
    let mut sd_w = shutdown.clone();
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sd_w.changed() => break,
                maybe = tx_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    if let Err(e) = tun_w.write_packet(&pkt).await {
                        log_error!("tun/dev", "write error on {}: {e}", tun_w.name);
                    }
                }
            }
        }
    });

    let _ = shutdown.changed().await;
    if let Some(wd) = watchdog {
        wd.abort();
    }
    reader.abort();
    writer.abort();
    let _ = stack_task.await;

    if let Some(ref mut g) = dns_guard {
        g.restore();
        log_info!("tun/dns", "/etc/resolv.conf restored");
    }
    if let Some(ref rg) = route_guard {
        rg.lock().await.restore();
        log_info!("tun", "routes restored, interface {} closed", tun.name);
    }
    Ok(())
}

#[cfg(windows)]
pub async fn serve(
    opts: TunOptions,
    router: Arc<Router>,
    default_route4: Option<win_net::DefaultRoute>,
    default_route6: Option<win_net::DefaultRoute>,
    bypass_ips: Vec<IpAddr>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use win_device::WintunDevice;
    use win_net::{
        configure_tun_interface, detect_default_route, detect_default_route6, flush_dns_cache,
        RouteGuard, WindowsDnsGuard,
    };

    let downloaded_dll = win_device::ensure_wintun_dll(&router).await?;
    let tun = Arc::new(WintunDevice::open(&opts.interface_name, downloaded_dll.as_deref())?);
    let ipv6_ok = configure_tun_interface(
        tun.luid,
        opts.address,
        opts.prefix,
        opts.address6,
        opts.prefix6,
        opts.mtu,
    )?;

    let active_ip6 = ipv6_ok.then_some(opts.address6);
    let route_guard = if opts.auto_route {
        let g = RouteGuard::install(
            tun.luid,
            opts.address,
            active_ip6,
            default_route4.as_ref(),
            default_route6.as_ref(),
            &bypass_ips,
        )?;
        log_info!(
            "tun",
            "Wintun adapter '{}' UP ({}/{}{}, mtu {}), auto-route active (bypass: {:?})",
            tun.name,
            opts.address,
            opts.prefix,
            if ipv6_ok {
                format!(", {}/{}", opts.address6, opts.prefix6)
            } else {
                String::new()
            },
            opts.mtu,
            bypass_ips
        );
        Some(Arc::new(Mutex::new(g)))
    } else {
        log_info!(
            "tun",
            "Wintun adapter '{}' UP ({}/{}, mtu {}), manual routing mode",
            tun.name, opts.address, opts.prefix, opts.mtu
        );
        None
    };

    // WAN watchdog for Windows interface changes (Wi-Fi / Ethernet reconnects)
    let watchdog = if let Some(ref rg) = route_guard {
        let rg = rg.clone();
        let bips = bypass_ips.clone();
        let mut last_oif4 = default_route4.as_ref().map(|d| (d.luid, d.gateway));
        let mut last_oif6 = default_route6.as_ref().map(|d| (d.luid, d.gateway));
        let mut sd_wd = shutdown.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_wd.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
                let cur4 = detect_default_route().ok().and_then(|s| s.default);
                let cur6 = detect_default_route6().ok().and_then(|s| s.default);
                let sig4 = cur4.as_ref().map(|d| (d.luid, d.gateway));
                let sig6 = cur6.as_ref().map(|d| (d.luid, d.gateway));

                if sig4 != last_oif4 || sig6 != last_oif6 {
                    if let Some(ref d) = cur4 {
                        log_warn!(
                            "tun/win",
                            "WAN IPv4 route changed -> ifindex={} (gw={:?}); refreshing bypass routes",
                            d.oif,
                            d.gateway
                        );
                    }
                    if cur4.is_some() || cur6.is_some() {
                        let mut g = rg.lock().await;
                        match g.refresh_bypass_routes(cur4.as_ref(), cur6.as_ref(), &bips) {
                            Ok(n) if n > 0 => {
                                log_info!("tun/win", "reinstalled {n} proxy bypass route(s) after WAN recovery");
                            }
                            Ok(_) => {}
                            Err(e) => {
                                log_error!("tun/win", "failed to refresh bypass routes: {}", format_error_chain(&e));
                            }
                        }
                    }
                    last_oif4 = sig4;
                    last_oif6 = sig6;
                }
            }
        }))
    } else {
        None
    };

    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(512);

    let stack_sd = shutdown.clone();
    let stack_cfg = StackConfig {
        mtu: opts.mtu as usize,
        tun_ip4: opts.address,
        tun_prefix4: opts.prefix,
        tun_ip6: active_ip6.map(|ip6| (ip6, opts.prefix6)),
        hijack_dns: opts.hijack_dns,
        dns_servers: opts.dns_servers.clone(),
        dns_cfg: opts.dns_cfg,
    };
    let stack_task = tokio::spawn(stack::run_stack(rx_rx, tx_tx, stack_cfg, router, stack_sd));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let tun_r = tun.clone();
    let stop_r = stop_flag.clone();
    let reader = tokio::task::spawn_blocking(move || {
        while !stop_r.load(Ordering::Relaxed) {
            match tun_r.read_packet_timeout(100) {
                Ok(Some(pkt)) => {
                    if rx_tx.blocking_send(pkt).is_err() {
                        break;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    if !stop_r.load(Ordering::Relaxed) {
                        log_error!("tun/wintun", "read error on {}: {e}", tun_r.name);
                    }
                    break;
                }
            }
        }
    });

    let tun_w = tun.clone();
    let mut sd_w = shutdown.clone();
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sd_w.changed() => break,
                maybe = tx_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    if let Err(e) = tun_w.write_packet(&pkt) {
                        log_error!("tun/wintun", "write error on {}: {e}", tun_w.name);
                    }
                }
            }
        }
    });

    // Install Windows DNS settings + NRPT catch-all AFTER the TUN stack/reader/writer
    // are live so the very first DNS query after cache flush is answered immediately.
    let mut dns_guard = if opts.auto_route && opts.hijack_dns {
        let gw4 = peer_ip4(opts.address);
        let gw6 = active_ip6.map(peer_ip6);
        match WindowsDnsGuard::install(tun.luid, gw4, gw6) {
            Ok(g) => {
                log_info!(
                    "tun/dns",
                    "Windows DNS hijack active (adapter '{}' -> {gw4}{}{}, upstreams {:?} via proxy TCP)",
                    tun.name,
                    gw6.map(|v| format!(", {v}")).unwrap_or_default(),
                    if g.nrpt_active() { ", NRPT anti-SMHNR active" } else { "" },
                    opts.dns_servers
                );
                Some(g)
            }
            Err(e) => {
                log_warn!(
                    "tun/dns",
                    "could not set Windows adapter DNS (DNS hijack still listens on {gw4}:53): {}",
                    format_error_chain(&e)
                );
                None
            }
        }
    } else {
        None
    };

    let _ = shutdown.changed().await;
    stop_flag.store(true, Ordering::Relaxed);
    if let Some(wd) = watchdog {
        wd.abort();
    }
    // Restore DNS policy & routes immediately on shutdown so console-close timeouts
    // never leave stale NRPT rules or routes behind.
    if let Some(ref mut g) = dns_guard {
        g.restore();
        log_info!("tun/dns", "Windows NRPT DNS policy restored");
    }
    if let Some(ref rg) = route_guard {
        rg.lock().await.restore();
    }
    writer.abort();
    let _ = reader.await;
    let _ = stack_task.await;

    flush_dns_cache();
    log_info!("tun", "routes restored, Wintun adapter '{}' closed", tun.name);
    Ok(())
}

#[cfg(target_os = "macos")]
pub async fn serve(
    opts: TunOptions,
    router: Arc<Router>,
    default_route4: Option<macos_net::DefaultRoute>,
    default_route6: Option<macos_net::DefaultRoute>,
    bypass_ips: Vec<IpAddr>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    use macos_device::MacOsTunDevice;
    use macos_net::{
        configure_tun_interface, detect_default_route, detect_default_route6, flush_dns_cache,
        MacOsDnsGuard, RouteGuard,
    };

    let tun = Arc::new(MacOsTunDevice::open(&opts.interface_name)?);
    let ipv6_ok = configure_tun_interface(
        &tun.name,
        opts.address,
        opts.prefix,
        opts.address6,
        opts.prefix6,
        opts.mtu,
    )?;

    let active_ip6 = ipv6_ok.then_some(opts.address6);
    let route_guard = if opts.auto_route {
        let g = RouteGuard::install(
            &tun.name,
            opts.address,
            active_ip6,
            default_route4.as_ref(),
            default_route6.as_ref(),
            &bypass_ips,
        )?;
        log_info!(
            "tun",
            "macOS interface {} UP ({}/{}{}, mtu {}), auto-route active (bypass: {:?})",
            tun.name,
            opts.address,
            opts.prefix,
            if ipv6_ok {
                format!(", {}/{}", opts.address6, opts.prefix6)
            } else {
                String::new()
            },
            opts.mtu,
            bypass_ips
        );
        Some(Arc::new(Mutex::new(g)))
    } else {
        log_info!(
            "tun",
            "macOS interface {} UP ({}/{}, mtu {}), manual routing mode",
            tun.name, opts.address, opts.prefix, opts.mtu
        );
        None
    };

    let watchdog = if let Some(ref rg) = route_guard {
        let rg = rg.clone();
        let bips = bypass_ips.clone();
        let mut last_sig4 = default_route4
            .as_ref()
            .map(|d| (d.iface_name.clone(), d.gateway));
        let mut last_sig6 = default_route6
            .as_ref()
            .map(|d| (d.iface_name.clone(), d.gateway));
        let mut sd_wd = shutdown.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_wd.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(4)) => {}
                }
                let cur4 = detect_default_route().ok().and_then(|s| s.default);
                let cur6 = detect_default_route6().ok().and_then(|s| s.default);
                let sig4 = cur4.as_ref().map(|d| (d.iface_name.clone(), d.gateway));
                let sig6 = cur6.as_ref().map(|d| (d.iface_name.clone(), d.gateway));
                if sig4 != last_sig4 || sig6 != last_sig6 {
                    if cur4.is_some() || cur6.is_some() {
                        let mut g = rg.lock().await;
                        match g.refresh_bypass_routes(cur4.as_ref(), cur6.as_ref(), &bips) {
                            Ok(n) if n > 0 => {
                                log_info!(
                                    "tun/macos",
                                    "reinstalled {n} proxy bypass route(s) after WAN recovery"
                                );
                            }
                            Ok(_) => {}
                            Err(e) => {
                                log_error!(
                                    "tun/macos",
                                    "failed to refresh bypass routes: {}",
                                    format_error_chain(&e)
                                );
                            }
                        }
                    }
                    last_sig4 = sig4;
                    last_sig6 = sig6;
                }
            }
        }))
    } else {
        None
    };

    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(512);

    let stack_sd = shutdown.clone();
    let stack_cfg = StackConfig {
        mtu: opts.mtu as usize,
        tun_ip4: opts.address,
        tun_prefix4: opts.prefix,
        tun_ip6: active_ip6.map(|ip6| (ip6, opts.prefix6)),
        hijack_dns: opts.hijack_dns,
        dns_servers: opts.dns_servers.clone(),
        dns_cfg: opts.dns_cfg,
    };
    let stack_task = tokio::spawn(stack::run_stack(rx_rx, tx_tx, stack_cfg, router, stack_sd));

    let tun_r = tun.clone();
    let mut sd_r = shutdown.clone();
    let mtu = opts.mtu as usize;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; mtu + 64];
        loop {
            tokio::select! {
                _ = sd_r.changed() => break,
                res = tun_r.read_packet(&mut buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            if rx_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            log_error!("tun/macos", "read error on {}: {e}", tun_r.name);
                            break;
                        }
                    }
                }
            }
        }
    });

    let tun_w = tun.clone();
    let mut sd_w = shutdown.clone();
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sd_w.changed() => break,
                maybe = tx_rx.recv() => {
                    let Some(pkt) = maybe else { break };
                    if let Err(e) = tun_w.write_packet(&pkt).await {
                        log_error!("tun/macos", "write error on {}: {e}", tun_w.name);
                    }
                }
            }
        }
    });

    let mut dns_guard = if opts.auto_route && opts.hijack_dns {
        let gw4 = peer_ip4(opts.address);
        let gw6 = active_ip6.map(peer_ip6);
        match MacOsDnsGuard::install(gw4, gw6) {
            Ok(g) => {
                log_info!(
                    "tun/dns",
                    "macOS DNS hijack active (utun '{}' -> {gw4}{}, upstreams {:?} via proxy TCP)",
                    tun.name,
                    gw6.map(|v| format!(", {v}")).unwrap_or_default(),
                    opts.dns_servers
                );
                Some(g)
            }
            Err(e) => {
                log_warn!(
                    "tun/dns",
                    "could not update macOS DNS settings (DNS hijack still listens on {gw4}:53): {}",
                    format_error_chain(&e)
                );
                None
            }
        }
    } else {
        None
    };

    let _ = shutdown.changed().await;
    if let Some(wd) = watchdog {
        wd.abort();
    }
    reader.abort();
    writer.abort();
    let _ = stack_task.await;

    if let Some(ref mut g) = dns_guard {
        g.restore();
        log_info!("tun/dns", "macOS DNS settings restored");
    }
    if let Some(ref rg) = route_guard {
        rg.lock().await.restore();
        log_info!("tun", "macOS routes restored, interface {} closed", tun.name);
    }
    flush_dns_cache();
    Ok(())
}

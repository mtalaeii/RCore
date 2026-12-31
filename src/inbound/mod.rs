//! Core inbound runtime: boots SOCKS5, HTTP, Mixed, and TUN inbounds and
//! handles clean Ctrl-C / SIGTERM shutdown.

pub mod http;
pub mod mixed;
pub mod socks5;
pub mod sysproxy;
pub mod tun;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::sync::watch;

use crate::config::{CoreConfig, InboundConfig};
use crate::geoshield::{GeoShieldPolicy, GeoShieldRuntime};
use crate::log::{emit_diagnostic, format_error_chain, Diagnostic, LogLevel};
use crate::outbound;
use crate::router::{ruleset, Router};
use crate::{log_debug, log_error, log_info, log_warn};

pub async fn run_core(cfg: CoreConfig) -> Result<()> {
    if cfg.inbounds.is_empty() {
        bail!("no inbounds configured (pass --socks, --http, --mixed, --tun, or a config file)");
    }

    log_debug!(
        "core",
        "booting {} inbound(s), {} outbound(s), {} route rule(s), {} rule_set(s)",
        cfg.inbounds.len(),
        cfg.outbounds.len(),
        cfg.route.rules.len(),
        cfg.route.rule_sets.len(),
    );

    // If a previous `rcore --tun` or `--geoshield` crashed or got SIGKILLed,
    // restore `/etc/resolv.conf` and GeoShield OS state BEFORE booting!
    tun::dns::recover_stale_resolv_conf();
    crate::geoshield::os_shield::recover_stale_geoshield();

    let has_tun_auto_route = cfg.inbounds.iter().any(|i| {
        matches!(
            i,
            InboundConfig::Tun {
                auto_route: true,
                ..
            }
        )
    });

    // Detect original IPv4 + IPv6 default routes BEFORE modifying routes so
    // outbound sockets can bind to the WAN interface and bypass routes work.
    let (default_route4, default_route6) = if has_tun_auto_route {
        let r4 = match tun::net::detect_default_route() {
            Ok(scan) => {
                if let Some(d) = scan.default {
                    log_info!(
                        "core/route",
                        "detected physical WAN IPv4 iface={} (ifindex={}) gw={:?} metric={}",
                        d.iface_name,
                        d.oif,
                        d.gateway,
                        d.metric
                    );
                    Some(d)
                } else {
                    emit_diagnostic(
                        LogLevel::Warn,
                        "core/route",
                        Diagnostic {
                            summary: "no IPv4 default route (0.0.0.0/0) found in system routing table",
                            cause: Some(format!(
                                "scanned {} unicast {} route(s); seen={:?}",
                                scan.total_main_routes, scan.family_name, scan.seen_routes
                            )),
                            detail: Some(
                                "TUN auto-route cannot add /32 bypass route via a physical gateway or pin outbound sockets"
                                    .into(),
                            ),
                            hint: Some(
                                "ensure Wi-Fi/Ethernet is connected with a default gateway, or pass --no-auto-route",
                            ),
                        },
                    );
                    None
                }
            }
            Err(e) => {
                emit_diagnostic(
                    LogLevel::Error,
                    "core/route",
                    Diagnostic {
                        summary: "failed to query IPv4 routing table",
                        cause: Some(format_error_chain(&e)),
                        detail: None,
                        hint: Some("verify network permissions and active network adapter"),
                    },
                );
                None
            }
        };
        let r6 = match tun::net::detect_default_route6() {
            Ok(scan) => {
                if let Some(d) = scan.default {
                    log_info!(
                        "core/route",
                        "detected physical WAN IPv6 iface={} (ifindex={}) gw={:?} metric={}",
                        d.iface_name,
                        d.oif,
                        d.gateway,
                        d.metric
                    );
                    Some(d)
                } else {
                    log_debug!(
                        "core/route",
                        "no IPv6 default route ({} unicast IPv6 routes seen)",
                        scan.total_main_routes
                    );
                    None
                }
            }
            Err(e) => {
                log_debug!("core/route", "IPv6 route table query skipped: {e:#}");
                None
            }
        };
        (r4, r6)
    } else {
        (None, None)
    };

    let bind_iface = default_route4
        .as_ref()
        .or(default_route6.as_ref())
        .map(|d| d.iface_name.clone())
        .filter(|s| !s.is_empty());

    let direct_tag = cfg
        .outbounds
        .iter()
        .find(|o| o.is_direct())
        .map(|o| o.tag().to_string());

    let (outbounds, bypass_ips) = outbound::build_all(&cfg.outbounds, bind_iface).await?;

    // Load configured rule-sets (e.g. `geoip-ir`, `geosite-ir` `.srs` files)
    // BEFORE installing TUN routes so remote downloads succeed cleanly over WAN/proxy.
    let mut loaded_rule_sets = HashMap::new();
    let fallback_direct = direct_tag
        .as_deref()
        .and_then(|t| outbounds.get(t))
        .cloned()
        .unwrap_or_else(|| {
            Arc::new(outbound::direct::DirectOutbound::new("direct".into(), None))
        });

    for rs_cfg in &cfg.route.rule_sets {
        let detour_tag = match rs_cfg {
            ruleset::RuleSetConfig::Remote { download_detour, .. } => download_detour.as_deref(),
            ruleset::RuleSetConfig::Local { .. } => None,
        };
        let detour = detour_tag
            .and_then(|t| outbounds.get(t))
            .cloned()
            .unwrap_or_else(|| fallback_direct.clone());

        match ruleset::load_rule_set(rs_cfg, &detour).await {
            Ok(rs) => {
                loaded_rule_sets.insert(rs.tag.clone(), rs);
            }
            Err(first_err) => {
                // If remote download via proxy detour failed, try direct once before warning.
                if detour_tag.is_some() {
                    log_warn!(
                        "ruleset",
                        "download '{}' via detour '{}' failed ({}); retrying direct...",
                        rs_cfg.tag(),
                        detour_tag.unwrap_or("?"),
                        format_error_chain(&first_err)
                    );
                    match ruleset::load_rule_set(rs_cfg, &fallback_direct).await {
                        Ok(rs) => {
                            loaded_rule_sets.insert(rs.tag.clone(), rs);
                            continue;
                        }
                        Err(e2) => {
                            log_error!(
                                "ruleset",
                                "failed to load rule_set '{}' (rules referencing it will be skipped): {}",
                                rs_cfg.tag(),
                                format_error_chain(&e2)
                            );
                        }
                    }
                } else {
                    log_error!(
                        "ruleset",
                        "failed to load rule_set '{}' (rules referencing it will be skipped): {}",
                        rs_cfg.tag(),
                        format_error_chain(&first_err)
                    );
                }
            }
        }
    }

    let geoshield_cfg = cfg.geoshield.clone();
    let geoshield_policy = Arc::new(GeoShieldPolicy::from_config(&geoshield_cfg));

    let router = Arc::new(
        Router::new(
            &cfg.route,
            outbounds,
            loaded_rule_sets,
            bypass_ips.clone(),
            direct_tag,
        )?
        .with_geoshield(geoshield_policy.clone()),
    );

    let sysproxy_target = sysproxy::SystemProxyTarget::from_inbounds(&cfg.inbounds);

    let (sd_tx, sd_rx) = watch::channel(false);
    let mut handles = Vec::new();
    let dns_cfg = cfg.dns.clone();

    for inbound in cfg.inbounds {
        let r = router.clone();
        let sd = sd_rx.clone();
        match inbound {
            InboundConfig::Socks { listen, auth, .. } => {
                handles.push(tokio::spawn(async move {
                    let mut attempts = 0u8;
                    loop {
                        match socks5::serve(listen, r.clone(), auth.clone(), sd.clone()).await {
                            Ok(()) => break,
                            Err(e) if is_addr_in_use(&e) && attempts < 8 => {
                                attempts += 1;
                                log_debug!("socks5", "port {listen} busy during restart (retry {attempts}/8)...");
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                            Err(e) => {
                                log_error!("socks5", "fatal inbound error: {}", format_error_chain(&e));
                                break;
                            }
                        }
                    }
                }));
            }
            InboundConfig::Http { listen, auth, .. } => {
                handles.push(tokio::spawn(async move {
                    let mut attempts = 0u8;
                    loop {
                        match http::serve(listen, r.clone(), auth.clone(), sd.clone()).await {
                            Ok(()) => break,
                            Err(e) if is_addr_in_use(&e) && attempts < 8 => {
                                attempts += 1;
                                log_debug!("http", "port {listen} busy during restart (retry {attempts}/8)...");
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                            Err(e) => {
                                log_error!("http", "fatal inbound error: {}", format_error_chain(&e));
                                break;
                            }
                        }
                    }
                }));
            }
            InboundConfig::Mixed { listen, auth, .. } => {
                handles.push(tokio::spawn(async move {
                    let mut attempts = 0u8;
                    loop {
                        match mixed::serve(listen, r.clone(), auth.clone(), sd.clone()).await {
                            Ok(()) => break,
                            Err(e) if is_addr_in_use(&e) && attempts < 8 => {
                                attempts += 1;
                                log_debug!("mixed", "port {listen} busy during restart (retry {attempts}/8)...");
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                            Err(e) => {
                                log_error!("mixed", "fatal inbound error: {}", format_error_chain(&e));
                                break;
                            }
                        }
                    }
                }));
            }
            InboundConfig::Tun {
                interface_name,
                address,
                prefix,
                address6,
                prefix6,
                mtu,
                auto_route,
                hijack_dns,
                dns_servers,
                ..
            } => {
                let dr4 = default_route4.clone();
                let dr6 = default_route6.clone();
                let bips = bypass_ips.clone();
                let dcfg = dns_cfg.clone();
                handles.push(tokio::spawn(async move {
                    let opts = tun::TunOptions {
                        interface_name,
                        address,
                        prefix,
                        address6,
                        prefix6,
                        mtu,
                        auto_route,
                        hijack_dns,
                        dns_servers,
                        dns_cfg: dcfg,
                    };
                    if let Err(e) = tun::serve(opts, r, dr4, dr6, bips, sd).await {
                        log_error!("tun", "fatal inbound error: {}", format_error_chain(&e));
                    }
                }));
            }
        }
    }

    let _sysproxy_guard = if !sysproxy_target.is_empty() {
        match sysproxy::SystemProxyGuard::enable(sysproxy_target) {
            Ok(g) => Some(g),
            Err(e) => {
                log_warn!(
                    "sysproxy",
                    "failed to enable OS system proxy: {}",
                    format_error_chain(&e)
                );
                None
            }
        }
    } else {
        None
    };

    let geoshield_runtime = if geoshield_cfg.enabled {
        let proxy_ob = router.default_outbound();
        Some(
            GeoShieldRuntime::start(
                geoshield_cfg,
                proxy_ob,
                geoshield_policy,
                sd_rx.clone(),
            )
            .await,
        )
    } else {
        None
    };

    log_info!("core", "rcore running — press Ctrl-C to stop");
    wait_shutdown_signal().await;
    drop(_sysproxy_guard);
    log_info!("core", "shutdown signal received, stopping inbounds...");
    let _ = sd_tx.send(true);
    if let Some(gs) = geoshield_runtime {
        gs.shutdown().await;
    }
    for h in handles {
        let _ = h.await;
    }
    log_info!("core", "stopped cleanly.");
    Ok(())
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sighup {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows as win_sig;
        // CRITICAL: when launched with CREATE_NO_WINDOW (from GUI) or after FreeConsole()
        // (elevated hidden TUN/GeoShield worker), installing console ctrl handlers can return
        // Err. Guard ALL of them (including ctrl_c!) with Option::ok() + pending() so a missing
        // console never triggers an immediate false shutdown right after connecting!
        let mut ctrl_c = win_sig::ctrl_c().ok();
        let mut ctrl_break = win_sig::ctrl_break().ok();
        let mut ctrl_close = win_sig::ctrl_close().ok();
        let mut ctrl_shutdown = win_sig::ctrl_shutdown().ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = ctrl_c {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = crate::elevate::wait_elevated_shutdown() => {}
            _ = async {
                if let Some(ref mut s) = ctrl_break {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = ctrl_close {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = ctrl_shutdown {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn is_addr_in_use(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            if ioe.kind() == std::io::ErrorKind::AddrInUse {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::config::RouteConfig;
    use crate::outbound::{direct::DirectOutbound, Outbound};

    fn direct_router() -> Arc<Router> {
        let mut obs: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        obs.insert(
            "direct".into(),
            Arc::new(DirectOutbound::new("direct".into(), None)),
        );
        let rcfg = RouteConfig {
            rules: vec![],
            rule_sets: vec![],
            final_outbound: "direct".into(),
            bypass_lan: true,
        };
        Arc::new(Router::new(&rcfg, obs, HashMap::new(), vec![], Some("direct".into())).unwrap())
    }

    #[tokio::test]
    async fn socks5_and_http_proxies_end_to_end() {
        // Local target server: replies "OK:<received>"
        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_ln.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong").await;
                        let _ = n;
                    }
                });
            }
        });

        let router = direct_router();
        let (sd_tx, sd_rx) = watch::channel(false);

        // Start a Mixed listener (tests BOTH SOCKS5 and HTTP on one port!)
        let probe_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = probe_ln.local_addr().unwrap();
        drop(probe_ln);
        tokio::spawn(mixed::serve(proxy_addr, router, None, sd_rx));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 1. Test SOCKS5 CONNECT
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);

        let port = target_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]])
            .await
            .unwrap();
        let mut conn_rep = [0u8; 10];
        s.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x00);
        s.write_all(b"hi").await.unwrap();
        let mut body = vec![0u8; 64];
        let n = s.read(&mut body).await.unwrap();
        assert!(String::from_utf8_lossy(&body[..n]).ends_with("pong"));

        // 2. Test HTTP CONNECT
        let mut h = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
        h.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let n = h.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        h.write_all(b"hi").await.unwrap();
        let n = h.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).ends_with("pong"));

        // 3. Test plain HTTP forwarding
        let mut p = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{target_addr}/hello HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        p.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        p.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("pong"));

        let _ = sd_tx.send(true);
    }
}

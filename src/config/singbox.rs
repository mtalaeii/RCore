//! Full `sing-box` (1.11 / 1.12+) JSON configuration parser & translator.
//!
//! Allows passing standard `sing-box` JSON configs directly to `rcore` (either as
//! a file `-c config.json` or an inline JSON string `-c '{ ... }'`), including:
//! - `log.level`
//! - `dns` (`local`, `fakeip`, rules routing specific domains to `local-dns`)
//! - `inbounds` (`tun` with CIDR `address: [...]`, `socks`/`http`/`mixed` with `listen` + `listen_port`)
//! - `outbounds` (`vmess`/`vless` with `server_port`, nested `tls` + `reality`, `transport`, `direct`, `block`)
//! - `route` (`rules` with string-or-array fields, `ip_is_private`, `action: sniff/hijack-dns/route/reject`,
//!   `rule_set` remote/local `.srs` files, `default_http_client`, and `http_clients` detour mapping)

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::config::{
    AuthConfig, CoreConfig, DnsConfig, InboundConfig, OutboundConfig, RouteConfig, RouteRule,
};
use crate::log::{LogConfig, LogLevel};
use crate::router::ruleset::RuleSetConfig;
use crate::transport::{SecurityConfig, TransportConfig};

fn str_or_vec(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

fn u16_or_vec(v: Option<&Value>) -> Vec<u16> {
    match v {
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).into_iter().collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_u64().and_then(|p| u16::try_from(p).ok()))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    Some((ip.parse().ok()?, p.parse().ok()?))
}

fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    Some((ip.parse().ok()?, p.parse().ok()?))
}

fn parse_listen_addr(obj: &Value) -> Result<SocketAddr> {
    let listen = obj
        .get("listen")
        .and_then(|v| v.as_str())
        .unwrap_or("127.0.0.1");
    if let Ok(sa) = listen.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let ip: IpAddr = listen
        .parse()
        .with_context(|| format!("invalid inbound listen IP '{listen}'"))?;
    let port = obj
        .get("listen_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| anyhow!("inbound missing 'listen_port'"))?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_auth(obj: &Value) -> Option<AuthConfig> {
    if let Some(a) = obj.get("auth") {
        let u = a.get("username")?.as_str()?.to_string();
        let p = a.get("password")?.as_str()?.to_string();
        return Some(AuthConfig { username: u, password: p });
    }
    if let Some(users) = obj.get("users").and_then(|v| v.as_array()) {
        let first = users.first()?;
        let u = first.get("username")?.as_str()?.to_string();
        let p = first.get("password")?.as_str()?.to_string();
        return Some(AuthConfig { username: u, password: p });
    }
    None
}

fn parse_singbox_tls(tls_val: Option<&Value>) -> SecurityConfig {
    let Some(t) = tls_val else {
        return SecurityConfig::None;
    };
    // Support rcore native format (`{"type": "tls" | "reality" | "none", ...}`)
    if let Some(ty) = t.get("type").and_then(|v| v.as_str()) {
        if let Ok(parsed) = serde_json::from_value::<SecurityConfig>(t.clone()) {
            return parsed;
        }
        if ty == "none" {
            return SecurityConfig::None;
        }
    }
    // sing-box format: `{ "enabled": true, "server_name": "...", "reality": { "enabled": true, ... } }`
    if !t.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return SecurityConfig::None;
    }
    let sni = t
        .get("server_name")
        .or_else(|| t.get("sni"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let alpn = str_or_vec(t.get("alpn"));
    let allow_insecure = t
        .get("insecure")
        .or_else(|| t.get("allow_insecure"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Some(r) = t.get("reality") {
        if r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            return SecurityConfig::Reality {
                sni,
                public_key: r
                    .get("public_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                short_id: r
                    .get("short_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                alpn,
            };
        }
    }
    SecurityConfig::Tls {
        sni,
        alpn,
        allow_insecure,
    }
}

fn parse_singbox_transport(tr_val: Option<&Value>) -> TransportConfig {
    let Some(tr) = tr_val else {
        return TransportConfig::Tcp;
    };
    let ty = tr
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let host = tr
        .get("host")
        .and_then(|v| v.as_str())
        .or_else(|| {
            tr.get("headers")
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();
    let path = tr
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    match ty.as_str() {
        "ws" | "websocket" => TransportConfig::Ws { host, path },
        "httpupgrade" => TransportConfig::HttpUpgrade { host, path },
        "grpc" => TransportConfig::Grpc {
            service_name: tr
                .get("service_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        },
        _ => TransportConfig::Tcp,
    }
}

/// Parse EITHER native `rcore` JSON OR standard `sing-box` JSON into `CoreConfig`.
pub fn parse_json_config(text: &str) -> Result<CoreConfig> {
    let root: Value = serde_json::from_str(text).context("parsing JSON configuration")?;

    // 1. Log config
    let mut log = LogConfig::default();
    if let Some(l) = root.get("log") {
        if let Some(lvl) = l.get("level").and_then(|v| v.as_str()) {
            log.level = LogLevel::parse(lvl)?;
        }
        if let Some(ts) = l.get("timestamp").and_then(|v| v.as_bool()) {
            log.timestamp = ts;
        }
        if let Some(out) = l.get("output").and_then(|v| v.as_str()) {
            if !out.is_empty() {
                log.output = Some(out.to_string());
            }
        }
    }

    // 2. DNS config (capture local-dns domains + upstream servers)
    let mut dns = DnsConfig::default();
    if let Some(d) = root.get("dns") {
        let mut local_tags = Vec::new();
        if let Some(servers) = d.get("servers").and_then(|v| v.as_array()) {
            for s in servers {
                let stype = s.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let tag = s.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                if stype == "local" || s.get("address").and_then(|v| v.as_str()) == Some("local") {
                    if !tag.is_empty() {
                        local_tags.push(tag.to_string());
                    }
                }
            }
        }
        if let Some(rules) = d.get("rules").and_then(|v| v.as_array()) {
            for r in rules {
                let server = r.get("server").and_then(|v| v.as_str()).unwrap_or("");
                if local_tags.iter().any(|t| t == server) {
                    dns.local_domains.extend(str_or_vec(r.get("domain")));
                    dns.local_domain_suffixes
                        .extend(str_or_vec(r.get("domain_suffix")));
                }
            }
        }
    }

    // 3. `http_clients` detour map (sing-box 1.12+: `default_http_client` -> `detour`)
    let mut http_client_detours: HashMap<String, String> = HashMap::new();
    if let Some(clients) = root.get("http_clients").and_then(|v| v.as_array()) {
        for c in clients {
            if let (Some(tag), Some(detour)) = (
                c.get("tag").and_then(|v| v.as_str()),
                c.get("detour").and_then(|v| v.as_str()),
            ) {
                http_client_detours.insert(tag.to_string(), detour.to_string());
            }
        }
    }

    // 4. Outbounds
    let mut outbounds = Vec::new();
    let ob_arr = root
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("JSON config missing 'outbounds' array"))?;
    for ob in ob_arr {
        let ty = ob
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("outbound missing 'type'"))?
            .to_ascii_lowercase();
        let tag = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or(&ty)
            .to_string();

        match ty.as_str() {
            "vmess" => {
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vmess outbound '{tag}' missing 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .or_else(|| ob.get("port"))
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| anyhow!("vmess outbound '{tag}' missing 'server_port'/'port'"))?;
                let uuid = ob
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vmess outbound '{tag}' missing 'uuid'"))?
                    .to_string();
                let alter_id = ob.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let security = ob
                    .get("security")
                    .and_then(|v| v.as_str())
                    .unwrap_or("aes-128-gcm")
                    .to_string();
                outbounds.push(OutboundConfig::Vmess {
                    tag,
                    server,
                    port,
                    uuid,
                    alter_id,
                    security,
                    tls: parse_singbox_tls(ob.get("tls")),
                    transport: parse_singbox_transport(ob.get("transport")),
                });
            }
            "vless" => {
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vless outbound '{tag}' missing 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .or_else(|| ob.get("port"))
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| anyhow!("vless outbound '{tag}' missing 'server_port'/'port'"))?;
                let uuid = ob
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vless outbound '{tag}' missing 'uuid'"))?
                    .to_string();
                let flow = ob
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                outbounds.push(OutboundConfig::Vless {
                    tag,
                    server,
                    port,
                    uuid,
                    flow,
                    tls: parse_singbox_tls(ob.get("tls")),
                    transport: parse_singbox_transport(ob.get("transport")),
                });
            }
            "direct" => outbounds.push(OutboundConfig::Direct { tag }),
            "block" => outbounds.push(OutboundConfig::Block { tag }),
            other => bail!("unsupported outbound type '{other}' (currently supported: vmess, vless, direct, block)"),
        }
    }

    // Ensure a direct and block outbound exist if the user referenced them implicitly.
    let direct_tag_name = outbounds
        .iter()
        .find_map(|o| matches!(o, OutboundConfig::Direct { .. }).then(|| o.tag().to_string()))
        .unwrap_or_else(|| "direct".to_string());
    if !outbounds.iter().any(|o| matches!(o, OutboundConfig::Direct { .. })) {
        outbounds.push(OutboundConfig::Direct {
            tag: direct_tag_name.clone(),
        });
    }
    let block_tag_name = outbounds
        .iter()
        .find_map(|o| matches!(o, OutboundConfig::Block { .. }).then(|| o.tag().to_string()))
        .unwrap_or_else(|| "block".to_string());
    if !outbounds.iter().any(|o| matches!(o, OutboundConfig::Block { .. })) {
        outbounds.push(OutboundConfig::Block {
            tag: block_tag_name.clone(),
        });
    }

    // 5. Route + Rule-Sets
    let mut route = RouteConfig {
        rules: Vec::new(),
        rule_sets: Vec::new(),
        final_outbound: outbounds
            .first()
            .map(|o| o.tag().to_string())
            .unwrap_or_else(|| "proxy".into()),
        bypass_lan: true,
    };
    let mut hijack_dns_from_route = false;

    if let Some(rt) = root.get("route") {
        if let Some(fin) = rt.get("final").and_then(|v| v.as_str()) {
            route.final_outbound = fin.to_string();
        }
        if let Some(bl) = rt.get("bypass_lan").and_then(|v| v.as_bool()) {
            route.bypass_lan = bl;
        }

        let default_detour = rt
            .get("default_http_client")
            .and_then(|v| v.as_str())
            .and_then(|c| http_client_detours.get(c))
            .cloned();

        if let Some(rs_arr) = rt.get("rule_set").and_then(|v| v.as_array()) {
            for rs in rs_arr {
                let ty = rs
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote")
                    .to_ascii_lowercase();
                let tag = rs
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("rule_set entry missing 'tag'"))?
                    .to_string();
                let format = rs
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("binary")
                    .to_string();
                match ty.as_str() {
                    "remote" => {
                        let url = rs
                            .get("url")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("remote rule_set '{tag}' missing 'url'"))?
                            .to_string();
                        let download_detour = rs
                            .get("download_detour")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                            .or_else(|| default_detour.clone());
                        route.rule_sets.push(RuleSetConfig::Remote {
                            tag,
                            format,
                            url,
                            download_detour,
                        });
                    }
                    "local" => {
                        let path = rs
                            .get("path")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("local rule_set '{tag}' missing 'path'"))?
                            .to_string();
                        route.rule_sets.push(RuleSetConfig::Local { tag, format, path });
                    }
                    other => bail!("unsupported rule_set type '{other}'"),
                }
            }
        }

        if let Some(rules_arr) = rt.get("rules").and_then(|v| v.as_array()) {
            for r in rules_arr {
                let action = r
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("route")
                    .to_ascii_lowercase();
                match action.as_str() {
                    "sniff" => continue, // built into rcore TUN automatically
                    "hijack-dns" => {
                        hijack_dns_from_route = true;
                        continue;
                    }
                    "reject" => {
                        route.rules.push(RouteRule {
                            domain: str_or_vec(r.get("domain")),
                            domain_suffix: str_or_vec(r.get("domain_suffix")),
                            domain_keyword: str_or_vec(r.get("domain_keyword")),
                            ip_cidr: str_or_vec(r.get("ip_cidr")),
                            ip_is_private: r
                                .get("ip_is_private")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            port: u16_or_vec(r.get("port")),
                            rule_set: str_or_vec(r.get("rule_set")),
                            outbound: block_tag_name.clone(),
                        });
                    }
                    "route" | "" => {
                        let Some(outbound) = r.get("outbound").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        route.rules.push(RouteRule {
                            domain: str_or_vec(r.get("domain")),
                            domain_suffix: str_or_vec(r.get("domain_suffix")),
                            domain_keyword: str_or_vec(r.get("domain_keyword")),
                            ip_cidr: str_or_vec(r.get("ip_cidr")),
                            ip_is_private: r
                                .get("ip_is_private")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            port: u16_or_vec(r.get("port")),
                            rule_set: str_or_vec(r.get("rule_set")),
                            outbound: outbound.to_string(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // 6. Inbounds
    let mut inbounds = Vec::new();
    if let Some(in_arr) = root.get("inbounds").and_then(|v| v.as_array()) {
        for ib in in_arr {
            let ty = ib
                .get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("inbound missing 'type'"))?
                .to_ascii_lowercase();
            let tag = ib
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or(&ty)
                .to_string();
            match ty.as_str() {
                "socks" => inbounds.push(InboundConfig::Socks {
                    tag,
                    listen: parse_listen_addr(ib)?,
                    auth: parse_auth(ib),
                }),
                "http" => inbounds.push(InboundConfig::Http {
                    tag,
                    listen: parse_listen_addr(ib)?,
                    auth: parse_auth(ib),
                }),
                "mixed" => inbounds.push(InboundConfig::Mixed {
                    tag,
                    listen: parse_listen_addr(ib)?,
                    auth: parse_auth(ib),
                }),
                "tun" => {
                    let mut addr4 = Ipv4Addr::new(172, 19, 0, 1);
                    let mut prefix4 = 30u8;
                    let mut addr6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
                    let mut prefix6 = 126u8;

                    // sing-box 1.10+: `address: ["172.18.0.1/30", "fdfe:dcba:9876::1/126"]`
                    if let Some(addrs) = ib.get("address").and_then(|v| v.as_array()) {
                        for entry in addrs.iter().filter_map(|v| v.as_str()) {
                            if let Some((ip, p)) = parse_cidr_v4(entry) {
                                addr4 = ip;
                                prefix4 = p;
                            } else if let Some((ip, p)) = parse_cidr_v6(entry) {
                                addr6 = ip;
                                prefix6 = p;
                            }
                        }
                    } else if let Some(s) = ib.get("address").and_then(|v| v.as_str()) {
                        if let Some((ip, p)) = parse_cidr_v4(s) {
                            addr4 = ip;
                            prefix4 = p;
                        } else if let Ok(ip) = s.parse::<Ipv4Addr>() {
                            addr4 = ip;
                            prefix4 = ib.get("prefix").and_then(|v| v.as_u64()).unwrap_or(30) as u8;
                        }
                    }
                    // Legacy sing-box `inet4_address` / `inet6_address`
                    if let Some(s) = ib.get("inet4_address").and_then(|v| v.as_str()) {
                        if let Some((ip, p)) = parse_cidr_v4(s) {
                            addr4 = ip;
                            prefix4 = p;
                        }
                    }
                    if let Some(s) = ib.get("inet6_address").and_then(|v| v.as_str()) {
                        if let Some((ip, p)) = parse_cidr_v6(s) {
                            addr6 = ip;
                            prefix6 = p;
                        }
                    }
                    if let Some(s) = ib.get("address6").and_then(|v| v.as_str()) {
                        if let Ok(ip) = s.parse::<Ipv6Addr>() {
                            addr6 = ip;
                            prefix6 = ib.get("prefix6").and_then(|v| v.as_u64()).unwrap_or(126) as u8;
                        }
                    }

                    let interface_name = ib
                        .get("interface_name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("rcore0")
                        .to_string();
                    let mtu = ib.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1500) as u16;
                    let auto_route = ib
                        .get("auto_route")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let hijack_dns = ib
                        .get("hijack_dns")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true)
                        || hijack_dns_from_route;
                    let dns_servers: Vec<SocketAddr> = ib
                        .get("dns_servers")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().and_then(|s| s.parse().ok()))
                                .collect()
                        })
                        .filter(|v: &Vec<SocketAddr>| !v.is_empty())
                        .unwrap_or_else(|| {
                            vec![
                                "1.1.1.1:53".parse().unwrap(),
                                "8.8.8.8:53".parse().unwrap(),
                            ]
                        });

                    inbounds.push(InboundConfig::Tun {
                        tag,
                        interface_name,
                        address: addr4,
                        prefix: prefix4,
                        address6: addr6,
                        prefix6,
                        mtu,
                        auto_route,
                        hijack_dns,
                        dns_servers,
                    });
                }
                other => bail!("unsupported inbound type '{other}' (supported: tun, socks, http, mixed)"),
            }
        }
    }

    Ok(CoreConfig {
        log,
        dns,
        inbounds,
        outbounds,
        route,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_singbox_tun_and_ruleset_json() {
        let json = r#"{
            "log": { "level": "error" },
            "dns": {
                "strategy": "prefer_ipv4",
                "servers": [
                    { "type": "local", "tag": "local-dns" },
                    { "type": "fakeip", "tag": "fakeip-dns", "inet4_range": "198.18.0.0/15" }
                ],
                "rules": [
                    { "domain": "sub.example.com", "action": "route", "server": "local-dns" }
                ]
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"],
                    "auto_route": true,
                    "strict_route": true
                }
            ],
            "outbounds": [
                {
                    "type": "vmess",
                    "tag": "proxy-out",
                    "server": "proxy.example.com",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000001",
                    "domain_resolver": "local-dns"
                },
                {
                    "type": "direct",
                    "tag": "direct-out",
                    "domain_resolver": "local-dns"
                }
            ],
            "route": {
                "auto_detect_interface": true,
                "rules": [
                    { "action": "sniff" },
                    { "port": 53, "action": "hijack-dns" },
                    { "ip_is_private": true, "action": "route", "outbound": "direct-out" },
                    { "domain": "sub.example.com", "action": "route", "outbound": "direct-out" },
                    { "rule_set": ["geoip-local", "geosite-local"], "action": "route", "outbound": "direct-out" }
                ],
                "default_http_client": "rule-set-client",
                "rule_set": [
                    { "type": "remote", "tag": "geoip-local", "format": "binary", "url": "https://rules.example.com/geoip.srs" },
                    { "type": "remote", "tag": "geosite-local", "format": "binary", "url": "https://rules.example.com/geosite.srs" }
                ]
            },
            "http_clients": [
                { "tag": "rule-set-client", "detour": "proxy-out" }
            ]
        }"#;

        let cfg = parse_json_config(json).unwrap();
        assert_eq!(cfg.log.level, LogLevel::Error);
        assert_eq!(cfg.route.final_outbound, "proxy-out");
        assert_eq!(cfg.route.rule_sets.len(), 2);
        assert_eq!(cfg.route.rules.len(), 3);
        assert_eq!(cfg.dns.local_domains, vec!["sub.example.com"]);
        match &cfg.inbounds[0] {
            InboundConfig::Tun { address, prefix, .. } => {
                assert_eq!(*address, Ipv4Addr::new(172, 18, 0, 1));
                assert_eq!(*prefix, 30);
            }
            _ => panic!("expected tun inbound"),
        }
        match &cfg.route.rule_sets[0] {
            RuleSetConfig::Remote { tag, download_detour, .. } => {
                assert_eq!(tag, "geoip-local");
                assert_eq!(download_detour.as_deref(), Some("proxy-out"));
            }
            _ => panic!("expected remote rule_set"),
        }
    }
}

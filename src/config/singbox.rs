//! Strict `sing-box` (1.11 / 1.12+) JSON configuration parser & serializer.
//!
//! `rcore` accepts **only** `sing-box`-compatible JSON configurations (both
//! files `-c config.json` and inline JSON strings `-c '{ ... }'`) and
//! `gen-config` emits valid `sing-box` JSON that works unmodified in both
//! `sing-box` and `rcore`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::config::{
    AuthConfig, CoreConfig, DnsConfig, InboundConfig, OutboundConfig, RouteConfig, RouteRule,
};
use crate::log::{LogConfig, LogLevel};
use crate::log_warn;
use crate::router::ruleset::RuleSetConfig;
use crate::transport::{SecurityConfig, TransportConfig};

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "log",
    "dns",
    "ntp",
    "certificate",
    "endpoints",
    "inbounds",
    "outbounds",
    "route",
    "services",
    "experimental",
    "http_clients",
];

const ALLOWED_LOG_KEYS: &[&str] = &["disabled", "level", "output", "timestamp"];

const ALLOWED_DNS_KEYS: &[&str] = &[
    "servers",
    "rules",
    "final",
    "strategy",
    "disable_cache",
    "disable_expire",
    "independent_cache",
    "cache_capacity",
    "reverse_mapping",
    "client_subnet",
    "fakeip",
];

const ALLOWED_ROUTE_KEYS: &[&str] = &[
    "rules",
    "rule_set",
    "final",
    "auto_detect_interface",
    "override_android_vpn",
    "default_interface",
    "default_mark",
    "default_domain_resolver",
    "default_network_interface",
    "default_http_client",
    "find_process",
    "geoip",
    "geosite",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
];

const ALLOWED_PROXY_INBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "listen",
    "listen_port",
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "udp_timeout",
    "detour",
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
    "users",
    "tls",
    "set_system_proxy",
];

const ALLOWED_TUN_INBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "interface_name",
    "address",
    "inet4_address",
    "inet6_address",
    "mtu",
    "gso",
    "auto_route",
    "iproute2_table_index",
    "iproute2_rule_index",
    "auto_redirect",
    "auto_redirect_input_mark",
    "auto_redirect_output_mark",
    "auto_redirect_reset_mark",
    "auto_redirect_nfqueue",
    "exclude_mptcp",
    "loopback_address",
    "strict_route",
    "route_address",
    "inet4_route_address",
    "inet6_route_address",
    "route_exclude_address",
    "inet4_route_exclude_address",
    "inet6_route_exclude_address",
    "route_address_set",
    "route_exclude_address_set",
    "endpoint_independent_nat",
    "udp_timeout",
    "stack",
    "include_interface",
    "exclude_interface",
    "include_uid",
    "include_uid_range",
    "exclude_uid",
    "exclude_uid_range",
    "include_android_user",
    "include_package",
    "exclude_package",
    "platform",
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
];

const ALLOWED_VMESS_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "uuid",
    "security",
    "alter_id",
    "global_padding",
    "authenticated_length",
    "network",
    "tls",
    "packet_encoding",
    "multiplex",
    "transport",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_VLESS_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "uuid",
    "flow",
    "network",
    "tls",
    "multiplex",
    "transport",
    "packet_encoding",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_DIRECT_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "override_address",
    "override_port",
    "proxy_protocol",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_TLS_KEYS: &[&str] = &[
    "enabled",
    "disable_sni",
    "server_name",
    "insecure",
    "alpn",
    "min_version",
    "max_version",
    "cipher_suites",
    "curve_preferences",
    "certificate",
    "certificate_path",
    "certificate_public_key_sha256",
    "client_certificate",
    "client_certificate_path",
    "client_key",
    "client_key_path",
    "fragment",
    "fragment_fallback_delay",
    "record_fragment",
    "ech",
    "utls",
    "reality",
];

const ALLOWED_SELECTOR_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "outbounds",
    "default",
    "interrupt_exist_connections",
];

const ALLOWED_URLTEST_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "outbounds",
    "url",
    "interval",
    "tolerance",
    "idle_timeout",
    "interrupt_exist_connections",
];

const ALLOWED_TROJAN_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "password",
    "network",
    "tls",
    "multiplex",
    "transport",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_SHADOWSOCKS_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "method",
    "password",
    "plugin",
    "plugin_opts",
    "network",
    "udp_over_tcp",
    "multiplex",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_WIREGUARD_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "system_interface",
    "gso",
    "interface_name",
    "local_address",
    "private_key",
    "peers",
    "server",
    "server_port",
    "peer_public_key",
    "pre_shared_key",
    "reserved",
    "workers",
    "mtu",
    "network",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_WIREGUARD_ENDPOINT_KEYS: &[&str] = &[
    "type",
    "tag",
    "system",
    "name",
    "mtu",
    "address",
    "private_key",
    "listen_port",
    "peers",
    "udp_timeout",
    "workers",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_HYSTERIA2_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "server_ports",
    "hop_interval",
    "up_mbps",
    "down_mbps",
    "obfs",
    "password",
    "network",
    "tls",
    "brutal_debug",
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_resolver",
    "domain_strategy",
    "fallback_delay",
    "bind_address_no_port",
    "network_strategy",
    "network_type",
    "fallback_network_type",
];

const ALLOWED_DNSTT_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "domain",
    "server",
    "pubkey",
    "public_key",
    "resolvers",
    "resolver",
    "doh",
    "dot",
    "client_id_size",
    "noiz",
    "mtu",
    "backend",
    "username",
    "password",
    "bind_interface",
];

const ALLOWED_SLIPSTREAM_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "domain",
    "server",
    "resolvers",
    "resolver",
    "doh",
    "dot",
    "sni",
    "server_name",
    "insecure",
    "allow_insecure",
    "tls",
    "backend",
    "username",
    "password",
    "bind_interface",
];

const ALLOWED_DNC_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "domains",
    "domain",
    "server",
    "pubkey",
    "public_key",
    "resolvers",
    "resolver",
    "direct",
    "tcp_resolver",
    "tcp-resolver",
    "psk",
    "carrier",
    "stealth",
    "full_tag",
    "full-tag",
    "hunt",
    "scan",
    "pps",
    "cache",
    "bind_interface",
];

const ALLOWED_TOR_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "bridges",
    "bridge",
    "bind_interface",
];

const KNOWN_UNIMPLEMENTED_SINGBOX_OUTBOUNDS: &[&str] = &[
    "hysteria",
    "tuic",
    "socks",
    "http",
    "ssh",
    "shadowtls",
    "anytls",
    "tor",
];

fn resolve_group_tag(
    tag: &str,
    groups: &HashMap<String, (Option<String>, Vec<String>)>,
    real_tags: &HashSet<String>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    if real_tags.contains(tag) {
        return Some(tag.to_string());
    }
    if !visited.insert(tag.to_string()) {
        return None;
    }
    let (default_member, members) = groups.get(tag)?;
    if let Some(def) = default_member {
        if let Some(found) = resolve_group_tag(def, groups, real_tags, visited) {
            return Some(found);
        }
    }
    for m in members {
        if let Some(found) = resolve_group_tag(m, groups, real_tags, visited) {
            return Some(found);
        }
    }
    None
}

fn expect_object<'a>(val: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>> {
    val.as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))
}

fn reject_unknown_keys(obj: &Map<String, Value>, allowed: &[&str], ctx: &str) -> Result<()> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            bail!("{ctx}: unknown or non-sing-box field '{key}'");
        }
    }
    Ok(())
}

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
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .into_iter()
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_u64().and_then(|p| u16::try_from(p).ok()))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    let prefix: u8 = p.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((ip.parse().ok()?, prefix))
}

fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    let prefix: u8 = p.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    Some((ip.parse().ok()?, prefix))
}

fn parse_singbox_log_level(s: &str) -> Result<LogLevel> {
    match s.trim().to_ascii_lowercase().as_str() {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        "fatal" | "panic" => Ok(LogLevel::Fatal),
        other => bail!(
            "invalid sing-box log.level '{other}' (expected: trace, debug, info, warn, error, fatal, panic; use 'disabled': true to turn logging off)"
        ),
    }
}

fn parse_listen_addr(obj: &Map<String, Value>, tag: &str) -> Result<SocketAddr> {
    let ip: IpAddr = match obj.get("listen") {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(v) => {
            let listen = v
                .as_str()
                .ok_or_else(|| anyhow!("inbound '{tag}': 'listen' must be an IP string"))?;
            if listen.parse::<SocketAddr>().is_ok() {
                bail!(
                    "inbound '{tag}': 'listen' ('{listen}') must be an IP address without a port in sing-box format (use 'listen' + 'listen_port')"
                );
            }
            listen
                .parse()
                .with_context(|| format!("inbound '{tag}': invalid listen IP '{listen}'"))?
        }
    };
    let port = obj
        .get("listen_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| {
            anyhow!("inbound '{tag}' missing valid integer 'listen_port' (required in sing-box)")
        })?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_auth(obj: &Map<String, Value>, tag: &str) -> Result<Option<AuthConfig>> {
    if obj.contains_key("auth") {
        bail!(
            "inbound '{tag}': field 'auth' is not valid in sing-box (use 'users': [{{\"username\": \"...\", \"password\": \"...\"}}])"
        );
    }
    let Some(users_val) = obj.get("users") else {
        return Ok(None);
    };
    let users = users_val
        .as_array()
        .ok_or_else(|| anyhow!("inbound '{tag}': 'users' must be an array"))?;
    let mut first_auth = None;
    for (idx, u) in users.iter().enumerate() {
        let uobj = expect_object(u, &format!("inbound '{tag}' users[{idx}]"))?;
        reject_unknown_keys(
            uobj,
            &["username", "password"],
            &format!("inbound '{tag}' users[{idx}]"),
        )?;
        let username = uobj
            .get("username")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("inbound '{tag}' users[{idx}] missing string 'username'"))?
            .to_string();
        let password = uobj
            .get("password")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("inbound '{tag}' users[{idx}] missing string 'password'"))?
            .to_string();
        if first_auth.is_none() {
            first_auth = Some(AuthConfig { username, password });
        }
    }
    Ok(first_auth)
}

fn extract_header_host(headers: Option<&Value>) -> String {
    let Some(h) = headers.and_then(|v| v.as_object()) else {
        return String::new();
    };
    for (k, v) in h {
        if k.eq_ignore_ascii_case("host") {
            if let Some(s) = v.as_str() {
                return s.to_string();
            }
            if let Some(first) = v.as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) {
                return first.to_string();
            }
        }
    }
    String::new()
}

fn parse_singbox_tls(tls_val: Option<&Value>, tag: &str) -> Result<SecurityConfig> {
    let Some(raw) = tls_val else {
        return Ok(SecurityConfig::None);
    };
    let ctx = format!("outbound '{tag}' tls");
    let t = expect_object(raw, &ctx)?;
    if t.contains_key("type") {
        bail!(
            "{ctx}: field 'type' is not valid in sing-box (use 'enabled': true and optional 'reality': {{\"enabled\": true, ...}})"
        );
    }
    if t.contains_key("sni") {
        bail!("{ctx}: field 'sni' is not valid in sing-box (use 'server_name')");
    }
    if t.contains_key("allow_insecure") {
        bail!("{ctx}: field 'allow_insecure' is not valid in sing-box (use 'insecure')");
    }
    if t.contains_key("public_key") || t.contains_key("short_id") {
        bail!("{ctx}: 'public_key' and 'short_id' must be nested inside 'tls.reality' in sing-box");
    }
    reject_unknown_keys(t, ALLOWED_TLS_KEYS, &ctx)?;

    let mut fingerprint = String::new();
    if let Some(utls_val) = t.get("utls") {
        let u = expect_object(utls_val, &format!("{ctx}.utls"))?;
        reject_unknown_keys(u, &["enabled", "fingerprint"], &format!("{ctx}.utls"))?;
        if let Some(fp) = u.get("fingerprint").and_then(|v| v.as_str()) {
            fingerprint = fp.to_string();
        }
    }

    let mut reality_obj: Option<&Map<String, Value>> = None;
    if let Some(r_val) = t.get("reality") {
        let r = expect_object(r_val, &format!("{ctx}.reality"))?;
        reject_unknown_keys(
            r,
            &["enabled", "public_key", "short_id"],
            &format!("{ctx}.reality"),
        )?;
        reality_obj = Some(r);
    }

    let enabled = match t.get("enabled") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow!("{ctx}: 'enabled' must be a boolean"))?,
    };
    if !enabled {
        return Ok(SecurityConfig::None);
    }

    let sni = t
        .get("server_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let alpn = str_or_vec(t.get("alpn"));
    let allow_insecure = t
        .get("insecure")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Some(r) = reality_obj {
        let r_enabled = match r.get("enabled") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| anyhow!("{ctx}.reality: 'enabled' must be a boolean"))?,
        };
        if r_enabled {
            return Ok(SecurityConfig::Reality {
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
                fingerprint,
            });
        }
    }

    Ok(SecurityConfig::Tls {
        sni,
        alpn,
        allow_insecure,
    })
}

fn parse_singbox_transport(tr_val: Option<&Value>, tag: &str) -> Result<TransportConfig> {
    let Some(raw) = tr_val else {
        return Ok(TransportConfig::Tcp);
    };
    let ctx = format!("outbound '{tag}' transport");
    let tr = expect_object(raw, &ctx)?;
    let ty = tr
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("{ctx} missing string 'type'"))?
        .to_ascii_lowercase();

    match ty.as_str() {
        "tcp" => bail!(
            "{ctx}: transport type 'tcp' is not valid in sing-box (omit 'transport' for plain TCP)"
        ),
        "websocket" => bail!(
            "{ctx}: transport type 'websocket' is not valid in sing-box (use 'ws')"
        ),
        "ws" => {
            if tr.contains_key("host") {
                bail!(
                    "{ctx}: ws transport does not accept 'host' in sing-box (use 'headers': {{\"Host\": \"...\"}})"
                );
            }
            reject_unknown_keys(
                tr,
                &[
                    "type",
                    "path",
                    "headers",
                    "max_early_data",
                    "early_data_header_name",
                ],
                &ctx,
            )?;
            let host = extract_header_host(tr.get("headers"));
            let path = tr
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(TransportConfig::Ws { host, path })
        }
        "httpupgrade" => {
            reject_unknown_keys(tr, &["type", "host", "path", "headers"], &ctx)?;
            let host = tr
                .get("host")
                .and_then(|v| v.as_str())
                .map(String::from)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| extract_header_host(tr.get("headers")));
            let path = tr
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(TransportConfig::HttpUpgrade { host, path })
        }
        "grpc" => {
            reject_unknown_keys(
                tr,
                &[
                    "type",
                    "service_name",
                    "idle_timeout",
                    "ping_timeout",
                    "permit_without_stream",
                ],
                &ctx,
            )?;
            Ok(TransportConfig::Grpc {
                service_name: tr
                    .get("service_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
        }
        other => bail!(
            "{ctx}: unsupported or invalid sing-box transport type '{other}' (supported: ws, httpupgrade, grpc)"
        ),
    }
}

fn parse_wg_reserved_json(val: Option<&Value>, ctx: &str) -> Result<[u8; 3]> {
    let Some(v) = val else {
        return Ok([0, 0, 0]);
    };
    if let Some(arr) = v.as_array() {
        if arr.is_empty() {
            return Ok([0, 0, 0]);
        }
        if arr.len() != 3 {
            bail!("{ctx}: 'reserved' array must have exactly 3 bytes (got {})", arr.len());
        }
        let mut out = [0u8; 3];
        for (i, item) in arr.iter().enumerate() {
            let b = item
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| anyhow!("{ctx}: 'reserved[{i}]' must be an integer 0..=255"))?;
            out[i] = b;
        }
        return Ok(out);
    }
    if let Some(s) = v.as_str() {
        return crate::config::share_link::parse_wg_reserved_str(s)
            .with_context(|| format!("{ctx}: invalid 'reserved'"));
    }
    bail!("{ctx}: 'reserved' must be a 3-byte integer array or Base64 string")
}

fn parse_singbox_wireguard(
    ob: &Map<String, Value>,
    tag: String,
    is_endpoint: bool,
) -> Result<OutboundConfig> {
    let ctx = if is_endpoint {
        format!("wireguard endpoint '{tag}'")
    } else {
        format!("wireguard outbound '{tag}'")
    };

    let private_key = ob
        .get("private_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("{ctx} missing string 'private_key'"))?
        .to_string();

    let mut local_address = str_or_vec(ob.get(if is_endpoint { "address" } else { "local_address" }));
    if local_address.is_empty() {
        local_address = str_or_vec(ob.get(if is_endpoint { "local_address" } else { "address" }));
    }
    if local_address.is_empty() {
        bail!(
            "{ctx} missing '{}' (at least one IPv4 or IPv6 CIDR required)",
            if is_endpoint { "address" } else { "local_address" }
        );
    }

    let mtu = ob
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u16::try_from(m).ok())
        .unwrap_or(1408);

    // Extract peer parameters either from `peers[0]` (sing-box 1.11+ / multi-peer)
    // or top-level `server` / `server_port` / `peer_public_key`.
    let peer_obj = ob
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .map(|p| expect_object(p, &format!("{ctx}.peers[0]")))
        .transpose()?;

    let server = peer_obj
        .and_then(|p| p.get("address").or_else(|| p.get("server")))
        .or_else(|| ob.get("server"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("{ctx} missing peer endpoint 'server' / 'peers[0].address'"))?
        .to_string();

    let port = peer_obj
        .and_then(|p| p.get("port").or_else(|| p.get("server_port")))
        .or_else(|| ob.get("server_port"))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| anyhow!("{ctx} missing valid integer 'server_port' / 'peers[0].port'"))?;

    let peer_public_key = peer_obj
        .and_then(|p| p.get("public_key").or_else(|| p.get("peer_public_key")))
        .or_else(|| ob.get("peer_public_key"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("{ctx} missing string 'peer_public_key' / 'peers[0].public_key'"))?
        .to_string();

    let pre_shared_key = peer_obj
        .and_then(|p| p.get("pre_shared_key"))
        .or_else(|| ob.get("pre_shared_key"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let reserved_val = peer_obj
        .and_then(|p| p.get("reserved"))
        .or_else(|| ob.get("reserved"));
    let reserved = parse_wg_reserved_json(reserved_val, &ctx)?;

    let keepalive = peer_obj
        .and_then(|p| p.get("persistent_keepalive_interval"))
        .and_then(|v| v.as_u64())
        .unwrap_or(25);

    // Validate keys and local addresses early
    let _ = crate::outbound::wireguard::noise::decode_wg_key(&private_key, "private_key")
        .with_context(|| ctx.clone())?;
    let _ = crate::outbound::wireguard::noise::decode_wg_key(&peer_public_key, "peer_public_key")
        .with_context(|| ctx.clone())?;
    if let Some(ref psk) = pre_shared_key {
        let _ = crate::outbound::wireguard::noise::decode_wg_key(psk, "pre_shared_key")
            .with_context(|| ctx.clone())?;
    }
    let _ = crate::outbound::wireguard::WgLocalAddrs::parse_list(&local_address)
        .with_context(|| ctx.clone())?;

    Ok(OutboundConfig::WireGuard {
        tag,
        server,
        port,
        private_key,
        peer_public_key,
        pre_shared_key,
        reserved,
        local_address,
        mtu,
        keepalive,
    })
}

fn parse_dns_server_addr(s: &Map<String, Value>) -> Option<SocketAddr> {
    let stype = s.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if stype == "tcp" || stype == "udp" {
        let server = s.get("server").and_then(|v| v.as_str())?;
        let ip: IpAddr = server.parse().ok()?;
        let port = s
            .get("server_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(53);
        return Some(SocketAddr::new(ip, port));
    }
    // Legacy sing-box 1.11 `address` format (e.g. "1.1.1.1", "tcp://1.1.1.1:53", "udp://8.8.8.8")
    if let Some(addr) = s.get("address").and_then(|v| v.as_str()) {
        let stripped = addr
            .strip_prefix("tcp://")
            .or_else(|| addr.strip_prefix("udp://"))
            .unwrap_or(addr);
        if let Ok(sa) = stripped.parse::<SocketAddr>() {
            return Some(sa);
        }
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, 53));
        }
    }
    None
}

/// Strictly parse a `sing-box` (1.11 / 1.12+) JSON configuration into `CoreConfig`.
/// Rejects non-sing-box keys and legacy `rcore`-native JSON formats.
pub fn parse_json_config(text: &str) -> Result<CoreConfig> {
    let root_val: Value = serde_json::from_str(text).context("parsing sing-box JSON configuration")?;
    let root = expect_object(&root_val, "sing-box config root")?;
    reject_unknown_keys(root, ALLOWED_TOP_LEVEL_KEYS, "sing-box config")?;

    // 1. Log config
    let mut log = LogConfig::default();
    if let Some(l_val) = root.get("log") {
        let l = expect_object(l_val, "log")?;
        if l.contains_key("format") || l.contains_key("color") {
            bail!(
                "log: fields 'format'/'color' are not valid in sing-box (allowed: disabled, level, output, timestamp; use CLI flags --log-format / --no-color)"
            );
        }
        reject_unknown_keys(l, ALLOWED_LOG_KEYS, "log")?;
        if let Some(lvl_val) = l.get("level") {
            let lvl = lvl_val
                .as_str()
                .ok_or_else(|| anyhow!("log.level must be a string"))?;
            log.level = parse_singbox_log_level(lvl)?;
        }
        if let Some(disabled_val) = l.get("disabled") {
            let disabled = disabled_val
                .as_bool()
                .ok_or_else(|| anyhow!("log.disabled must be a boolean"))?;
            if disabled {
                log.level = LogLevel::Off;
            }
        }
        if let Some(ts_val) = l.get("timestamp") {
            log.timestamp = ts_val
                .as_bool()
                .ok_or_else(|| anyhow!("log.timestamp must be a boolean"))?;
        }
        if let Some(out_val) = l.get("output") {
            let out = out_val
                .as_str()
                .ok_or_else(|| anyhow!("log.output must be a string"))?;
            if !out.is_empty() {
                log.output = Some(out.to_string());
            }
        }
    }

    // 2. DNS config (capture local-dns domains + plain-IP upstream servers)
    let mut dns = DnsConfig::default();
    let mut remote_dns_servers: Vec<SocketAddr> = Vec::new();
    if let Some(d_val) = root.get("dns") {
        let d = expect_object(d_val, "dns")?;
        if d.contains_key("local_domains") || d.contains_key("local_domain_suffixes") {
            bail!(
                "dns: fields 'local_domains'/'local_domain_suffixes' are not valid in sing-box (use 'dns.servers' + 'dns.rules')"
            );
        }
        reject_unknown_keys(d, ALLOWED_DNS_KEYS, "dns")?;

        let mut local_tags = Vec::new();
        if let Some(servers_val) = d.get("servers") {
            let servers = servers_val
                .as_array()
                .ok_or_else(|| anyhow!("dns.servers must be an array"))?;
            for (idx, s_val) in servers.iter().enumerate() {
                let s = expect_object(s_val, &format!("dns.servers[{idx}]"))?;
                let stype = s.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let tag = s.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                let is_local =
                    stype == "local" || s.get("address").and_then(|v| v.as_str()) == Some("local");
                if is_local {
                    if !tag.is_empty() {
                        local_tags.push(tag.to_string());
                    }
                } else if stype != "fakeip" {
                    if let Some(sa) = parse_dns_server_addr(s) {
                        if !remote_dns_servers.contains(&sa) {
                            remote_dns_servers.push(sa);
                        }
                    }
                }
            }
        }
        if let Some(rules_val) = d.get("rules") {
            let rules = rules_val
                .as_array()
                .ok_or_else(|| anyhow!("dns.rules must be an array"))?;
            for (idx, r_val) in rules.iter().enumerate() {
                let r = expect_object(r_val, &format!("dns.rules[{idx}]"))?;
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
    if let Some(clients_val) = root.get("http_clients") {
        let clients = clients_val
            .as_array()
            .ok_or_else(|| anyhow!("http_clients must be an array"))?;
        for (idx, c_val) in clients.iter().enumerate() {
            let c = expect_object(c_val, &format!("http_clients[{idx}]"))?;
            if let (Some(tag), Some(detour)) = (
                c.get("tag").and_then(|v| v.as_str()),
                c.get("detour").and_then(|v| v.as_str()),
            ) {
                http_client_detours.insert(tag.to_string(), detour.to_string());
            }
        }
    }

    // 4. Outbounds (plus sing-box 1.11+ `endpoints` for WireGuard)
    let mut outbounds = Vec::new();
    let mut group_outbounds: HashMap<String, (Option<String>, Vec<String>)> = HashMap::new();
    let mut dns_outbound_tags: HashSet<String> = HashSet::new();
    let mut first_declared_tag: Option<String> = None;
    let mut skipped_singbox_outbounds: Vec<String> = Vec::new();

    if let Some(ep_val) = root.get("endpoints") {
        let ep_arr = ep_val
            .as_array()
            .ok_or_else(|| anyhow!("sing-box 'endpoints' must be an array"))?;
        for (idx, ep_item) in ep_arr.iter().enumerate() {
            let ep = expect_object(ep_item, &format!("endpoints[{idx}]"))?;
            let ty = ep
                .get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("endpoints[{idx}] missing string 'type'"))?
                .to_ascii_lowercase();
            let tag = ep
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or(&ty)
                .to_string();
            if ty == "wireguard" {
                reject_unknown_keys(
                    ep,
                    ALLOWED_WIREGUARD_ENDPOINT_KEYS,
                    &format!("wireguard endpoint '{tag}'"),
                )?;
                if first_declared_tag.is_none() {
                    first_declared_tag = Some(tag.clone());
                }
                outbounds.push(parse_singbox_wireguard(ep, tag, true)?);
            } else {
                log_warn!(
                    "config/singbox",
                    "skipping sing-box endpoint '{tag}' of currently unsupported type '{ty}'"
                );
                skipped_singbox_outbounds.push(format!("{tag} ({ty})"));
            }
        }
    }

    let empty_ob_arr = Vec::new();
    let ob_arr = match root.get("outbounds") {
        Some(v) => v
            .as_array()
            .ok_or_else(|| anyhow!("sing-box 'outbounds' must be an array"))?,
        None if !outbounds.is_empty() => &empty_ob_arr,
        None => bail!("sing-box config missing 'outbounds' array"),
    };
    for (idx, ob_val) in ob_arr.iter().enumerate() {
        let ob = expect_object(ob_val, &format!("outbounds[{idx}]"))?;
        let ty = ob
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("outbounds[{idx}] missing string 'type'"))?
            .to_ascii_lowercase();
        let tag = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or(&ty)
            .to_string();
        if first_declared_tag.is_none() {
            first_declared_tag = Some(tag.clone());
        }

        match ty.as_str() {
            "vmess" => {
                if ob.contains_key("port") {
                    bail!(
                        "vmess outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_VMESS_OUTBOUND_KEYS,
                    &format!("vmess outbound '{tag}'"),
                )?;
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vmess outbound '{tag}' missing string 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        anyhow!("vmess outbound '{tag}' missing valid integer 'server_port'")
                    })?;
                let uuid = ob
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vmess outbound '{tag}' missing string 'uuid'"))?
                    .to_string();
                let alter_id = ob.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let security = ob
                    .get("security")
                    .and_then(|v| v.as_str())
                    .unwrap_or("aes-128-gcm")
                    .to_string();
                let tls = parse_singbox_tls(ob.get("tls"), &tag)?;
                let transport = parse_singbox_transport(ob.get("transport"), &tag)?;
                outbounds.push(OutboundConfig::Vmess {
                    tag,
                    server,
                    port,
                    uuid,
                    alter_id,
                    security,
                    tls,
                    transport,
                });
            }
            "vless" => {
                if ob.contains_key("port") {
                    bail!(
                        "vless outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_VLESS_OUTBOUND_KEYS,
                    &format!("vless outbound '{tag}'"),
                )?;
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vless outbound '{tag}' missing string 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        anyhow!("vless outbound '{tag}' missing valid integer 'server_port'")
                    })?;
                let uuid = ob
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("vless outbound '{tag}' missing string 'uuid'"))?
                    .to_string();
                let flow = ob
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let tls = parse_singbox_tls(ob.get("tls"), &tag)?;
                let transport = parse_singbox_transport(ob.get("transport"), &tag)?;
                outbounds.push(OutboundConfig::Vless {
                    tag,
                    server,
                    port,
                    uuid,
                    flow,
                    tls,
                    transport,
                });
            }
            "trojan" => {
                if ob.contains_key("port") {
                    bail!(
                        "trojan outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_TROJAN_OUTBOUND_KEYS,
                    &format!("trojan outbound '{tag}'"),
                )?;
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("trojan outbound '{tag}' missing string 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        anyhow!("trojan outbound '{tag}' missing valid integer 'server_port'")
                    })?;
                let password = ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("trojan outbound '{tag}' missing string 'password'"))?
                    .to_string();
                let tls = parse_singbox_tls(ob.get("tls"), &tag)?;
                let transport = parse_singbox_transport(ob.get("transport"), &tag)?;
                outbounds.push(OutboundConfig::Trojan {
                    tag,
                    server,
                    port,
                    password,
                    tls,
                    transport,
                });
            }
            "shadowsocks" => {
                if ob.contains_key("port") {
                    bail!(
                        "shadowsocks outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_SHADOWSOCKS_OUTBOUND_KEYS,
                    &format!("shadowsocks outbound '{tag}'"),
                )?;
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("shadowsocks outbound '{tag}' missing string 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        anyhow!("shadowsocks outbound '{tag}' missing valid integer 'server_port'")
                    })?;
                let method = ob
                    .get("method")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("shadowsocks outbound '{tag}' missing string 'method'"))?
                    .to_string();
                let password = ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        anyhow!("shadowsocks outbound '{tag}' missing string 'password'")
                    })?
                    .to_string();
                if let Some(plugin) = ob
                    .get("plugin")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    bail!(
                        "shadowsocks outbound '{tag}': SIP003 plugin '{plugin}' is not supported"
                    );
                }
                // Validate method/key early so config errors surface immediately.
                let parsed_method = crate::outbound::shadowsocks::SsMethod::parse(&method)
                    .with_context(|| format!("shadowsocks outbound '{tag}'"))?;
                let _ = crate::outbound::shadowsocks::SsKeys::derive(parsed_method, &password)
                    .with_context(|| format!("shadowsocks outbound '{tag}'"))?;
                outbounds.push(OutboundConfig::Shadowsocks {
                    tag,
                    server,
                    port,
                    method: parsed_method.canonical_name().to_string(),
                    password,
                });
            }
            "wireguard" => {
                if ob.contains_key("port") {
                    bail!(
                        "wireguard outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port' or 'peers')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_WIREGUARD_OUTBOUND_KEYS,
                    &format!("wireguard outbound '{tag}'"),
                )?;
                outbounds.push(parse_singbox_wireguard(ob, tag, false)?);
            }
            "hysteria2" => {
                if ob.contains_key("port") {
                    bail!(
                        "hysteria2 outbound '{tag}': field 'port' is not valid in sing-box (use 'server_port')"
                    );
                }
                reject_unknown_keys(
                    ob,
                    ALLOWED_HYSTERIA2_OUTBOUND_KEYS,
                    &format!("hysteria2 outbound '{tag}'"),
                )?;
                let server = ob
                    .get("server")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("hysteria2 outbound '{tag}' missing string 'server'"))?
                    .to_string();
                let port = ob
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| {
                        anyhow!("hysteria2 outbound '{tag}' missing valid integer 'server_port'")
                    })?;
                let password = ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let up_mbps = ob.get("up_mbps").and_then(|v| v.as_u64()).unwrap_or(0);
                let down_mbps = ob.get("down_mbps").and_then(|v| v.as_u64()).unwrap_or(0);

                let obfs_salamander = if let Some(obfs_val) = ob.get("obfs") {
                    let obfs = expect_object(obfs_val, &format!("hysteria2 outbound '{tag}' obfs"))?;
                    let otype = obfs
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if otype.is_empty() || otype == "none" {
                        None
                    } else if otype == "salamander" {
                        let pw = obfs
                            .get("password")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                anyhow!(
                                    "hysteria2 outbound '{tag}' obfs: salamander requires non-empty 'password'"
                                )
                            })?;
                        Some(pw.to_string())
                    } else {
                        bail!(
                            "hysteria2 outbound '{tag}': unsupported obfs type '{otype}' (supported: salamander)"
                        );
                    }
                } else {
                    None
                };

                let tls_cfg = parse_singbox_tls(ob.get("tls"), &tag)?;
                let (sni, alpn, allow_insecure) = match tls_cfg {
                    SecurityConfig::Tls {
                        sni,
                        alpn,
                        allow_insecure,
                    } => (sni, alpn, allow_insecure),
                    SecurityConfig::None => (String::new(), Vec::new(), false),
                    SecurityConfig::Reality { .. } => {
                        bail!("hysteria2 outbound '{tag}': REALITY is not valid for Hysteria2")
                    }
                };

                outbounds.push(OutboundConfig::Hysteria2 {
                    tag,
                    server,
                    port,
                    password,
                    sni,
                    alpn,
                    allow_insecure,
                    obfs_salamander,
                    up_mbps,
                    down_mbps,
                });
            }
            "dnstt" | "noizdns" | "vaydns" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_DNSTT_OUTBOUND_KEYS,
                    &format!("dnstt outbound '{tag}'"),
                )?;
                let domain = ob
                    .get("domain")
                    .or_else(|| ob.get("server"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("dnstt outbound '{tag}' missing string 'domain'"))?
                    .to_string();
                let pubkey = ob
                    .get("pubkey")
                    .or_else(|| ob.get("public_key"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("dnstt outbound '{tag}' missing string 'pubkey'"))?
                    .to_string();
                let mut resolvers = str_or_vec(ob.get("resolvers"));
                if resolvers.is_empty() {
                    resolvers = str_or_vec(ob.get("resolver"));
                }
                if resolvers.is_empty() {
                    resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
                }
                let doh = ob
                    .get("doh")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let dot = ob
                    .get("dot")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let client_id_size = ob
                    .get("client_id_size")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(8);
                let noiz = ty == "noizdns"
                    || ob.get("noiz").and_then(|v| v.as_bool()).unwrap_or(false);
                let mtu = ob
                    .get("mtu")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .filter(|&m| m >= 48);
                let backend = ob
                    .get("backend")
                    .and_then(|v| v.as_str())
                    .unwrap_or("socks")
                    .to_string();
                let username = ob
                    .get("username")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let password = ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);

                outbounds.push(OutboundConfig::Dnstt {
                    tag,
                    domain,
                    pubkey,
                    resolvers,
                    doh,
                    dot,
                    client_id_size,
                    noiz,
                    mtu,
                    backend,
                    username,
                    password,
                });
            }
            "slipstream" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_SLIPSTREAM_OUTBOUND_KEYS,
                    &format!("slipstream outbound '{tag}'"),
                )?;
                let domain = ob
                    .get("domain")
                    .or_else(|| ob.get("server"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("slipstream outbound '{tag}' missing string 'domain'"))?
                    .to_string();
                let mut resolvers = str_or_vec(ob.get("resolvers"));
                if resolvers.is_empty() {
                    resolvers = str_or_vec(ob.get("resolver"));
                }
                if resolvers.is_empty() {
                    resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
                }
                let doh = ob
                    .get("doh")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let dot = ob
                    .get("dot")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let mut sni = ob
                    .get("sni")
                    .or_else(|| ob.get("server_name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut allow_insecure = ob
                    .get("insecure")
                    .or_else(|| ob.get("allow_insecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if let Some(tls_val) = ob.get("tls") {
                    if let Ok(SecurityConfig::Tls {
                        sni: tsni,
                        allow_insecure: tins,
                        ..
                    }) = parse_singbox_tls(Some(tls_val), &tag)
                    {
                        if !tsni.is_empty() {
                            sni = tsni;
                        }
                        allow_insecure = tins;
                    }
                }
                let backend = ob
                    .get("backend")
                    .and_then(|v| v.as_str())
                    .unwrap_or("socks")
                    .to_string();
                let username = ob
                    .get("username")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let password = ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);

                outbounds.push(OutboundConfig::Slipstream {
                    tag,
                    domain,
                    resolvers,
                    doh,
                    dot,
                    sni,
                    allow_insecure,
                    backend,
                    username,
                    password,
                });
            }
            "dnc" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_DNC_OUTBOUND_KEYS,
                    &format!("dnc outbound '{tag}'"),
                )?;
                let mut domains = str_or_vec(ob.get("domains"));
                if domains.is_empty() {
                    domains = str_or_vec(ob.get("domain"));
                }
                if domains.is_empty() {
                    domains = str_or_vec(ob.get("server"));
                }
                if domains.is_empty() {
                    bail!("dnc outbound '{tag}' missing 'domains' or 'domain'");
                }
                let pubkey = ob
                    .get("pubkey")
                    .or_else(|| ob.get("public_key"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("dnc outbound '{tag}' missing string 'pubkey'"))?
                    .to_string();
                let mut resolvers = str_or_vec(ob.get("resolvers"));
                if resolvers.is_empty() {
                    resolvers = str_or_vec(ob.get("resolver"));
                }
                let direct = ob
                    .get("direct")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let tcp_resolver = ob
                    .get("tcp_resolver")
                    .or_else(|| ob.get("tcp-resolver"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let scan = str_or_vec(ob.get("scan"));
                let hunt = ob
                    .get("hunt")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                    || !scan.is_empty();
                let pps = ob
                    .get("pps")
                    .and_then(|v| v.as_f64())
                    .filter(|v| v.is_finite() && *v >= 10.0)
                    .unwrap_or(300.0);
                let cache = ob
                    .get("cache")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                if resolvers.is_empty() && direct.is_none() && tcp_resolver.is_none() && !hunt {
                    resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
                }
                let psk = ob
                    .get("psk")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let carrier = ob
                    .get("carrier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("txt")
                    .to_string();
                let stealth = ob
                    .get("stealth")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let full_tag = ob
                    .get("full_tag")
                    .or_else(|| ob.get("full-tag"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                outbounds.push(OutboundConfig::Dnc {
                    tag,
                    domains,
                    pubkey,
                    resolvers,
                    direct,
                    tcp_resolver,
                    psk,
                    carrier,
                    stealth,
                    full_tag,
                    hunt,
                    scan,
                    pps,
                    cache,
                });
            }
            "tor" | "snowflake" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_TOR_OUTBOUND_KEYS,
                    &format!("tor outbound '{tag}'"),
                )?;
                let mut bridges = str_or_vec(ob.get("bridges"));
                if bridges.is_empty() {
                    bridges = str_or_vec(ob.get("bridge"));
                }
                outbounds.push(OutboundConfig::Tor { tag, bridges });
            }
            "direct" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_DIRECT_OUTBOUND_KEYS,
                    &format!("direct outbound '{tag}'"),
                )?;
                outbounds.push(OutboundConfig::Direct { tag });
            }
            "block" => {
                reject_unknown_keys(ob, &["type", "tag"], &format!("block outbound '{tag}'"))?;
                outbounds.push(OutboundConfig::Block { tag });
            }
            "selector" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_SELECTOR_OUTBOUND_KEYS,
                    &format!("selector outbound '{tag}'"),
                )?;
                let members = str_or_vec(ob.get("outbounds"));
                let default_member = ob
                    .get("default")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                group_outbounds.insert(tag, (default_member, members));
            }
            "urltest" => {
                reject_unknown_keys(
                    ob,
                    ALLOWED_URLTEST_OUTBOUND_KEYS,
                    &format!("urltest outbound '{tag}'"),
                )?;
                let members = str_or_vec(ob.get("outbounds"));
                group_outbounds.insert(tag, (None, members));
            }
            "dns" => {
                reject_unknown_keys(ob, &["type", "tag"], &format!("dns outbound '{tag}'"))?;
                dns_outbound_tags.insert(tag);
            }
            other if KNOWN_UNIMPLEMENTED_SINGBOX_OUTBOUNDS.contains(&other) => {
                log_warn!(
                    "config/singbox",
                    "skipping sing-box outbound '{tag}' of currently unsupported type '{other}'"
                );
                skipped_singbox_outbounds.push(format!("{tag} ({other})"));
            }
            other => bail!(
                "unsupported outbound type '{other}' (currently supported: vmess, vless, trojan, shadowsocks, wireguard, hysteria2, dnstt, noizdns, vaydns, slipstream, direct, block, selector, urltest)"
            ),
        }
    }

    if outbounds.is_empty() && !skipped_singbox_outbounds.is_empty() {
        bail!(
            "sing-box config has no supported outbound (only unsupported types found: {}; supported: vmess, vless, trojan, shadowsocks, wireguard, hysteria2, dnstt, slipstream, direct)",
            skipped_singbox_outbounds.join(", ")
        );
    }

    // Ensure internal direct and block outbounds exist for router LAN bypass & `action: "reject"`.
    let direct_tag_name = outbounds
        .iter()
        .find_map(|o| matches!(o, OutboundConfig::Direct { .. }).then(|| o.tag().to_string()))
        .unwrap_or_else(|| "direct".to_string());
    if !outbounds.iter().any(|o| matches!(o, OutboundConfig::Direct { .. })) {
        outbounds.push(OutboundConfig::Direct {
            tag: direct_tag_name,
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

    let real_tags: HashSet<String> = outbounds.iter().map(|o| o.tag().to_string()).collect();
    let resolve_outbound = |tag: &str| -> String {
        let mut visited = HashSet::new();
        resolve_group_tag(tag, &group_outbounds, &real_tags, &mut visited)
            .unwrap_or_else(|| tag.to_string())
    };

    // 5. Route + Rule-Sets
    let default_final_outbound = first_declared_tag
        .as_deref()
        .map(&resolve_outbound)
        .filter(|t| real_tags.contains(t))
        .or_else(|| outbounds.first().map(|o| o.tag().to_string()))
        .unwrap_or_else(|| "proxy".into());

    let mut route = RouteConfig {
        rules: Vec::new(),
        rule_sets: Vec::new(),
        final_outbound: default_final_outbound,
        bypass_lan: true,
    };
    let mut hijack_dns_from_route = false;

    if let Some(rt_val) = root.get("route") {
        let rt = expect_object(rt_val, "route")?;
        if rt.contains_key("rule_sets") {
            bail!("route: field 'rule_sets' is not valid in sing-box (use 'rule_set')");
        }
        if rt.contains_key("bypass_lan") {
            bail!(
                "route: field 'bypass_lan' is not valid in sing-box (use a route rule with 'ip_is_private': true)"
            );
        }
        reject_unknown_keys(rt, ALLOWED_ROUTE_KEYS, "route")?;

        if let Some(fin_val) = rt.get("final") {
            let fin = fin_val
                .as_str()
                .ok_or_else(|| anyhow!("route.final must be a string"))?;
            route.final_outbound = resolve_outbound(fin);
        }

        let default_detour = rt
            .get("default_http_client")
            .and_then(|v| v.as_str())
            .and_then(|c| http_client_detours.get(c))
            .map(|d| resolve_outbound(d));

        if let Some(rs_val) = rt.get("rule_set") {
            let rs_arr = rs_val
                .as_array()
                .ok_or_else(|| anyhow!("route.rule_set must be an array"))?;
            for (idx, rs_item) in rs_arr.iter().enumerate() {
                let rs = expect_object(rs_item, &format!("route.rule_set[{idx}]"))?;
                let ty = rs
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote")
                    .to_ascii_lowercase();
                let tag = rs
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("route.rule_set[{idx}] missing string 'tag'"))?
                    .to_string();
                let format = rs
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("binary")
                    .to_string();
                if format != "binary" && format != "source" {
                    bail!(
                        "rule_set '{tag}': invalid format '{format}' (expected 'binary' or 'source')"
                    );
                }
                match ty.as_str() {
                    "remote" => {
                        reject_unknown_keys(
                            rs,
                            &[
                                "type",
                                "tag",
                                "format",
                                "url",
                                "download_detour",
                                "update_interval",
                                "http_client",
                            ],
                            &format!("remote rule_set '{tag}'"),
                        )?;
                        let url = rs
                            .get("url")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("remote rule_set '{tag}' missing string 'url'"))?
                            .to_string();
                        let download_detour = rs
                            .get("download_detour")
                            .and_then(|v| v.as_str())
                            .map(&resolve_outbound)
                            .or_else(|| default_detour.clone());
                        route.rule_sets.push(RuleSetConfig::Remote {
                            tag,
                            format,
                            url,
                            download_detour,
                        });
                    }
                    "local" => {
                        reject_unknown_keys(
                            rs,
                            &["type", "tag", "format", "path"],
                            &format!("local rule_set '{tag}'"),
                        )?;
                        let path = rs
                            .get("path")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("local rule_set '{tag}' missing string 'path'"))?
                            .to_string();
                        route.rule_sets.push(RuleSetConfig::Local { tag, format, path });
                    }
                    other => bail!("unsupported rule_set type '{other}' (supported: remote, local)"),
                }
            }
        }

        if let Some(rules_val) = rt.get("rules") {
            let rules_arr = rules_val
                .as_array()
                .ok_or_else(|| anyhow!("route.rules must be an array"))?;
            for (idx, r_val) in rules_arr.iter().enumerate() {
                let r = expect_object(r_val, &format!("route.rules[{idx}]"))?;
                let action = r
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("route")
                    .to_ascii_lowercase();
                match action.as_str() {
                    "sniff" | "resolve" | "route-options" => continue,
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
                        if dns_outbound_tags.contains(outbound) {
                            hijack_dns_from_route = true;
                            continue;
                        }
                        let resolved_ob = resolve_outbound(outbound);
                        if !real_tags.contains(&resolved_ob) {
                            continue;
                        }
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
                            outbound: resolved_ob,
                        });
                    }
                    other => bail!(
                        "route.rules[{idx}]: invalid sing-box rule action '{other}' (expected: route, reject, hijack-dns, sniff, resolve, route-options)"
                    ),
                }
            }
        }
    }

    // 6. Inbounds
    let mut inbounds = Vec::new();
    if let Some(in_val) = root.get("inbounds") {
        let in_arr = in_val
            .as_array()
            .ok_or_else(|| anyhow!("inbounds must be an array"))?;
        for (idx, ib_val) in in_arr.iter().enumerate() {
            let ib = expect_object(ib_val, &format!("inbounds[{idx}]"))?;
            let ty = ib
                .get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("inbounds[{idx}] missing string 'type'"))?
                .to_ascii_lowercase();
            let tag = ib
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or(&ty)
                .to_string();
            match ty.as_str() {
                "socks" => {
                    let auth = parse_auth(ib, &tag)?;
                    reject_unknown_keys(
                        ib,
                        ALLOWED_PROXY_INBOUND_KEYS,
                        &format!("socks inbound '{tag}'"),
                    )?;
                    let set_system_proxy = ib
                        .get("set_system_proxy")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    inbounds.push(InboundConfig::Socks {
                        tag: tag.clone(),
                        listen: parse_listen_addr(ib, &tag)?,
                        auth,
                        set_system_proxy,
                    });
                }
                "http" => {
                    let auth = parse_auth(ib, &tag)?;
                    reject_unknown_keys(
                        ib,
                        ALLOWED_PROXY_INBOUND_KEYS,
                        &format!("http inbound '{tag}'"),
                    )?;
                    let set_system_proxy = ib
                        .get("set_system_proxy")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    inbounds.push(InboundConfig::Http {
                        tag: tag.clone(),
                        listen: parse_listen_addr(ib, &tag)?,
                        auth,
                        set_system_proxy,
                    });
                }
                "mixed" => {
                    let auth = parse_auth(ib, &tag)?;
                    reject_unknown_keys(
                        ib,
                        ALLOWED_PROXY_INBOUND_KEYS,
                        &format!("mixed inbound '{tag}'"),
                    )?;
                    let set_system_proxy = ib
                        .get("set_system_proxy")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    inbounds.push(InboundConfig::Mixed {
                        tag: tag.clone(),
                        listen: parse_listen_addr(ib, &tag)?,
                        auth,
                        set_system_proxy,
                    });
                }
                "tun" => {
                    for bad in ["prefix", "address6", "prefix6"] {
                        if ib.contains_key(bad) {
                            bail!(
                                "tun inbound '{tag}': field '{bad}' is not valid in sing-box (use CIDR array 'address': [\"172.19.0.1/30\", \"fdfe:dcba:9876::1/126\"])"
                            );
                        }
                    }
                    if ib.contains_key("hijack_dns") {
                        bail!(
                            "tun inbound '{tag}': field 'hijack_dns' is not valid in sing-box (use a route rule with 'action': 'hijack-dns')"
                        );
                    }
                    if ib.contains_key("dns_servers") {
                        bail!(
                            "tun inbound '{tag}': field 'dns_servers' is not valid in sing-box (configure 'dns.servers')"
                        );
                    }
                    reject_unknown_keys(
                        ib,
                        ALLOWED_TUN_INBOUND_KEYS,
                        &format!("tun inbound '{tag}'"),
                    )?;

                    let mut addr4 = Ipv4Addr::new(172, 19, 0, 1);
                    let mut prefix4 = 30u8;
                    let mut addr6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
                    let mut prefix6 = 126u8;

                    // sing-box 1.10+: `address` is a CIDR string or array of CIDR strings.
                    if let Some(addr_val) = ib.get("address") {
                        let entries: Vec<&str> = match addr_val {
                            Value::String(s) => vec![s.as_str()],
                            Value::Array(arr) => {
                                let mut out = Vec::with_capacity(arr.len());
                                for item in arr {
                                    let s = item.as_str().ok_or_else(|| {
                                        anyhow!("tun inbound '{tag}': 'address' entries must be CIDR strings")
                                    })?;
                                    out.push(s);
                                }
                                out
                            }
                            _ => bail!("tun inbound '{tag}': 'address' must be a CIDR string or array of CIDR strings"),
                        };
                        for entry in entries {
                            if let Some((ip, p)) = parse_cidr_v4(entry) {
                                addr4 = ip;
                                prefix4 = p;
                            } else if let Some((ip, p)) = parse_cidr_v6(entry) {
                                addr6 = ip;
                                prefix6 = p;
                            } else {
                                bail!(
                                    "tun inbound '{tag}': invalid CIDR '{entry}' in 'address' (expected e.g. \"172.19.0.1/30\" or \"fdfe:dcba:9876::1/126\")"
                                );
                            }
                        }
                    }
                    // Legacy sing-box `inet4_address` / `inet6_address` (CIDR string or array).
                    if let Some(v4_val) = ib.get("inet4_address") {
                        for entry in str_or_vec(Some(v4_val)) {
                            let (ip, p) = parse_cidr_v4(&entry).ok_or_else(|| {
                                anyhow!(
                                    "tun inbound '{tag}': invalid IPv4 CIDR '{entry}' in 'inet4_address'"
                                )
                            })?;
                            addr4 = ip;
                            prefix4 = p;
                        }
                    }
                    if let Some(v6_val) = ib.get("inet6_address") {
                        for entry in str_or_vec(Some(v6_val)) {
                            let (ip, p) = parse_cidr_v6(&entry).ok_or_else(|| {
                                anyhow!(
                                    "tun inbound '{tag}': invalid IPv6 CIDR '{entry}' in 'inet6_address'"
                                )
                            })?;
                            addr6 = ip;
                            prefix6 = p;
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
                    // rcore's TUN stack intercepts DNS when requested via `route.rules`
                    // (`action: "hijack-dns"`) and by default to avoid DNS leaks on
                    // minimal sing-box TUN configs.
                    let _ = hijack_dns_from_route;
                    let hijack_dns = true;
                    let dns_servers = if remote_dns_servers.is_empty() {
                        vec![
                            "1.1.1.1:53".parse().unwrap(),
                            "8.8.8.8:53".parse().unwrap(),
                        ]
                    } else {
                        remote_dns_servers.clone()
                    };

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
                other => bail!(
                    "unsupported inbound type '{other}' (supported: tun, socks, http, mixed)"
                ),
            }
        }
    }

    Ok(CoreConfig {
        log,
        dns,
        inbounds,
        outbounds,
        route,
        geoshield: Default::default(),
    })
}

fn to_singbox_tls(sec: &SecurityConfig) -> Option<Value> {
    match sec {
        SecurityConfig::None => None,
        SecurityConfig::Tls {
            sni,
            alpn,
            allow_insecure,
        } => {
            let mut obj = Map::new();
            obj.insert("enabled".into(), Value::Bool(true));
            if !sni.is_empty() {
                obj.insert("server_name".into(), Value::String(sni.clone()));
            }
            if *allow_insecure {
                obj.insert("insecure".into(), Value::Bool(true));
            }
            if !alpn.is_empty() {
                obj.insert("alpn".into(), json!(alpn));
            }
            Some(Value::Object(obj))
        }
        SecurityConfig::Reality {
            sni,
            public_key,
            short_id,
            alpn,
            fingerprint,
        } => {
            let mut obj = Map::new();
            obj.insert("enabled".into(), Value::Bool(true));
            if !sni.is_empty() {
                obj.insert("server_name".into(), Value::String(sni.clone()));
            }
            if !alpn.is_empty() {
                obj.insert("alpn".into(), json!(alpn));
            }
            let fp = if fingerprint.is_empty() {
                "chrome"
            } else {
                fingerprint.as_str()
            };
            obj.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp,
                }),
            );
            let mut reality = Map::new();
            reality.insert("enabled".into(), Value::Bool(true));
            reality.insert("public_key".into(), Value::String(public_key.clone()));
            if !short_id.is_empty() {
                reality.insert("short_id".into(), Value::String(short_id.clone()));
            }
            obj.insert("reality".into(), Value::Object(reality));
            Some(Value::Object(obj))
        }
    }
}

fn to_singbox_transport(tr: &TransportConfig) -> Option<Value> {
    match tr {
        TransportConfig::Tcp => None,
        TransportConfig::Ws { host, path } => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("ws".into()));
            if !path.is_empty() {
                obj.insert("path".into(), Value::String(path.clone()));
            }
            if !host.is_empty() {
                obj.insert("headers".into(), json!({ "Host": host }));
            }
            Some(Value::Object(obj))
        }
        TransportConfig::HttpUpgrade { host, path } => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("httpupgrade".into()));
            if !host.is_empty() {
                obj.insert("host".into(), Value::String(host.clone()));
            }
            if !path.is_empty() {
                obj.insert("path".into(), Value::String(path.clone()));
            }
            Some(Value::Object(obj))
        }
        TransportConfig::Grpc { service_name } => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("grpc".into()));
            if !service_name.is_empty() {
                obj.insert("service_name".into(), Value::String(service_name.clone()));
            }
            Some(Value::Object(obj))
        }
    }
}

/// Convert a `CoreConfig` into a standard `sing-box` (1.12+) JSON `Value`.
pub fn to_singbox_json(cfg: &CoreConfig) -> Value {
    let mut root = Map::new();

    // 1. Log
    let mut log_obj = Map::new();
    if cfg.log.level == LogLevel::Off {
        log_obj.insert("disabled".into(), Value::Bool(true));
    } else {
        log_obj.insert(
            "level".into(),
            Value::String(cfg.log.level.as_json_str().into()),
        );
    }
    log_obj.insert("timestamp".into(), Value::Bool(cfg.log.timestamp));
    if let Some(ref output) = cfg.log.output {
        if !output.is_empty() {
            log_obj.insert("output".into(), Value::String(output.clone()));
        }
    }
    root.insert("log".into(), Value::Object(log_obj));

    let tun_inbound = cfg.inbounds.iter().find_map(|ib| match ib {
        InboundConfig::Tun {
            hijack_dns,
            dns_servers,
            ..
        } => Some((*hijack_dns, dns_servers.as_slice())),
        _ => None,
    });
    let has_tun = tun_inbound.is_some();

    let proxy_tag = cfg
        .outbounds
        .iter()
        .find_map(|o| match o {
            OutboundConfig::Vless { tag, .. }
            | OutboundConfig::Vmess { tag, .. }
            | OutboundConfig::Trojan { tag, .. }
            | OutboundConfig::Shadowsocks { tag, .. }
            | OutboundConfig::WireGuard { tag, .. }
            | OutboundConfig::Hysteria2 { tag, .. }
            | OutboundConfig::Dnstt { tag, .. }
            | OutboundConfig::Slipstream { tag, .. }
            | OutboundConfig::Dnc { tag, .. }
            | OutboundConfig::Tor { tag, .. } => Some(tag.as_str()),
            _ => None,
        })
        .unwrap_or(cfg.route.final_outbound.as_str());

    let direct_tag = cfg.outbounds.iter().find_map(|o| match o {
        OutboundConfig::Direct { tag } => Some(tag.as_str()),
        _ => None,
    });

    let block_tags: HashSet<&str> = cfg
        .outbounds
        .iter()
        .filter_map(|o| match o {
            OutboundConfig::Block { tag } => Some(tag.as_str()),
            _ => None,
        })
        .collect();

    // 2. DNS (emitted for TUN or when local DNS rules are present)
    let emit_dns = has_tun
        || !cfg.dns.local_domains.is_empty()
        || !cfg.dns.local_domain_suffixes.is_empty();
    if emit_dns {
        let mut servers = Vec::new();
        if let Some((_, dns_servers)) = tun_inbound {
            let primary = dns_servers
                .first()
                .copied()
                .unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());
            let mut remote = Map::new();
            remote.insert("type".into(), Value::String("tcp".into()));
            remote.insert("tag".into(), Value::String("remote-dns".into()));
            remote.insert("server".into(), Value::String(primary.ip().to_string()));
            if primary.port() != 53 {
                remote.insert("server_port".into(), json!(primary.port()));
            }
            remote.insert("detour".into(), Value::String(proxy_tag.into()));
            servers.push(Value::Object(remote));
        }
        servers.push(json!({
            "type": "local",
            "tag": "local-dns",
        }));

        let mut dns_obj = Map::new();
        dns_obj.insert("servers".into(), Value::Array(servers));

        if !cfg.dns.local_domains.is_empty() || !cfg.dns.local_domain_suffixes.is_empty() {
            let mut rule = Map::new();
            if !cfg.dns.local_domains.is_empty() {
                rule.insert("domain".into(), json!(cfg.dns.local_domains));
            }
            if !cfg.dns.local_domain_suffixes.is_empty() {
                rule.insert("domain_suffix".into(), json!(cfg.dns.local_domain_suffixes));
            }
            rule.insert("action".into(), Value::String("route".into()));
            rule.insert("server".into(), Value::String("local-dns".into()));
            dns_obj.insert("rules".into(), Value::Array(vec![Value::Object(rule)]));
        }

        dns_obj.insert(
            "final".into(),
            Value::String(if has_tun { "remote-dns" } else { "local-dns" }.into()),
        );
        root.insert("dns".into(), Value::Object(dns_obj));
    }

    // 3. Inbounds
    let mut inbounds_out = Vec::with_capacity(cfg.inbounds.len());
    for ib in &cfg.inbounds {
        match ib {
            InboundConfig::Socks {
                tag,
                listen,
                auth,
                set_system_proxy,
            }
            | InboundConfig::Http {
                tag,
                listen,
                auth,
                set_system_proxy,
            }
            | InboundConfig::Mixed {
                tag,
                listen,
                auth,
                set_system_proxy,
            } => {
                let ty = match ib {
                    InboundConfig::Socks { .. } => "socks",
                    InboundConfig::Http { .. } => "http",
                    InboundConfig::Mixed { .. } => "mixed",
                    InboundConfig::Tun { .. } => unreachable!(),
                };
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String(ty.into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("listen".into(), Value::String(listen.ip().to_string()));
                obj.insert("listen_port".into(), json!(listen.port()));
                if *set_system_proxy {
                    obj.insert("set_system_proxy".into(), json!(true));
                }
                if let Some(a) = auth {
                    obj.insert(
                        "users".into(),
                        json!([{ "username": a.username, "password": a.password }]),
                    );
                }
                inbounds_out.push(Value::Object(obj));
            }
            InboundConfig::Tun {
                tag,
                interface_name,
                address,
                prefix,
                address6,
                prefix6,
                mtu,
                auto_route,
                ..
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("tun".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                if !interface_name.is_empty() {
                    obj.insert(
                        "interface_name".into(),
                        Value::String(interface_name.clone()),
                    );
                }
                obj.insert(
                    "address".into(),
                    json!([
                        format!("{address}/{prefix}"),
                        format!("{address6}/{prefix6}"),
                    ]),
                );
                obj.insert("mtu".into(), json!(mtu));
                obj.insert("auto_route".into(), Value::Bool(*auto_route));
                obj.insert("strict_route".into(), Value::Bool(true));
                inbounds_out.push(Value::Object(obj));
            }
        }
    }
    root.insert("inbounds".into(), Value::Array(inbounds_out));

    // 4. Outbounds (omit `block` outbound — sing-box 1.12+ uses `action: "reject"` in route.rules)
    let mut outbounds_out = Vec::with_capacity(cfg.outbounds.len());
    for ob in &cfg.outbounds {
        match ob {
            OutboundConfig::Vmess {
                tag,
                server,
                port,
                uuid,
                alter_id,
                security,
                tls,
                transport,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("vmess".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                obj.insert("uuid".into(), Value::String(uuid.clone()));
                obj.insert("security".into(), Value::String(security.clone()));
                obj.insert("alter_id".into(), json!(alter_id));
                if let Some(t) = to_singbox_tls(tls) {
                    obj.insert("tls".into(), t);
                }
                if let Some(tr) = to_singbox_transport(transport) {
                    obj.insert("transport".into(), tr);
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Vless {
                tag,
                server,
                port,
                uuid,
                flow,
                tls,
                transport,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("vless".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                obj.insert("uuid".into(), Value::String(uuid.clone()));
                if !flow.is_empty() {
                    obj.insert("flow".into(), Value::String(flow.clone()));
                }
                if let Some(t) = to_singbox_tls(tls) {
                    obj.insert("tls".into(), t);
                }
                if let Some(tr) = to_singbox_transport(transport) {
                    obj.insert("transport".into(), tr);
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Trojan {
                tag,
                server,
                port,
                password,
                tls,
                transport,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("trojan".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                obj.insert("password".into(), Value::String(password.clone()));
                if let Some(t) = to_singbox_tls(tls) {
                    obj.insert("tls".into(), t);
                }
                if let Some(tr) = to_singbox_transport(transport) {
                    obj.insert("transport".into(), tr);
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Shadowsocks {
                tag,
                server,
                port,
                method,
                password,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("shadowsocks".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                obj.insert("method".into(), Value::String(method.clone()));
                obj.insert("password".into(), Value::String(password.clone()));
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::WireGuard {
                tag,
                server,
                port,
                private_key,
                peer_public_key,
                pre_shared_key,
                reserved,
                local_address,
                mtu,
                ..
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("wireguard".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                obj.insert("local_address".into(), json!(local_address));
                obj.insert("private_key".into(), Value::String(private_key.clone()));
                obj.insert(
                    "peer_public_key".into(),
                    Value::String(peer_public_key.clone()),
                );
                if let Some(psk) = pre_shared_key {
                    obj.insert("pre_shared_key".into(), Value::String(psk.clone()));
                }
                if *reserved != [0, 0, 0] {
                    obj.insert("reserved".into(), json!(reserved));
                }
                obj.insert("mtu".into(), json!(mtu));
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Hysteria2 {
                tag,
                server,
                port,
                password,
                sni,
                alpn,
                allow_insecure,
                obfs_salamander,
                up_mbps,
                down_mbps,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("hysteria2".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("server".into(), Value::String(server.clone()));
                obj.insert("server_port".into(), json!(port));
                if !password.is_empty() {
                    obj.insert("password".into(), Value::String(password.clone()));
                }
                if *up_mbps > 0 {
                    obj.insert("up_mbps".into(), json!(up_mbps));
                }
                if *down_mbps > 0 {
                    obj.insert("down_mbps".into(), json!(down_mbps));
                }
                if let Some(pw) = obfs_salamander {
                    obj.insert(
                        "obfs".into(),
                        json!({
                            "type": "salamander",
                            "password": pw,
                        }),
                    );
                }
                let mut tls_obj = Map::new();
                tls_obj.insert("enabled".into(), Value::Bool(true));
                if !sni.is_empty() {
                    tls_obj.insert("server_name".into(), Value::String(sni.clone()));
                }
                if !alpn.is_empty() {
                    tls_obj.insert("alpn".into(), json!(alpn));
                }
                if *allow_insecure {
                    tls_obj.insert("insecure".into(), Value::Bool(true));
                }
                obj.insert("tls".into(), Value::Object(tls_obj));
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Dnstt {
                tag,
                domain,
                pubkey,
                resolvers,
                doh,
                dot,
                client_id_size,
                noiz,
                mtu,
                backend,
                username,
                password,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("dnstt".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("domain".into(), Value::String(domain.clone()));
                obj.insert("pubkey".into(), Value::String(pubkey.clone()));
                if !resolvers.is_empty() {
                    obj.insert("resolvers".into(), json!(resolvers));
                }
                if let Some(d) = doh {
                    obj.insert("doh".into(), Value::String(d.clone()));
                }
                if let Some(d) = dot {
                    obj.insert("dot".into(), Value::String(d.clone()));
                }
                if *client_id_size != 8 {
                    obj.insert("client_id_size".into(), json!(client_id_size));
                }
                if *noiz {
                    obj.insert("noiz".into(), Value::Bool(true));
                }
                if let Some(m) = mtu {
                    obj.insert("mtu".into(), json!(m));
                }
                if !backend.is_empty() && backend != "socks" {
                    obj.insert("backend".into(), Value::String(backend.clone()));
                }
                if let Some(u) = username {
                    obj.insert("username".into(), Value::String(u.clone()));
                }
                if let Some(p) = password {
                    obj.insert("password".into(), Value::String(p.clone()));
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Slipstream {
                tag,
                domain,
                resolvers,
                doh,
                dot,
                sni,
                allow_insecure,
                backend,
                username,
                password,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("slipstream".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("domain".into(), Value::String(domain.clone()));
                if !resolvers.is_empty() {
                    obj.insert("resolvers".into(), json!(resolvers));
                }
                if let Some(d) = doh {
                    obj.insert("doh".into(), Value::String(d.clone()));
                }
                if let Some(d) = dot {
                    obj.insert("dot".into(), Value::String(d.clone()));
                }
                if !sni.is_empty() {
                    obj.insert("sni".into(), Value::String(sni.clone()));
                }
                obj.insert("insecure".into(), Value::Bool(*allow_insecure));
                if !backend.is_empty() && backend != "socks" {
                    obj.insert("backend".into(), Value::String(backend.clone()));
                }
                if let Some(u) = username {
                    obj.insert("username".into(), Value::String(u.clone()));
                }
                if let Some(p) = password {
                    obj.insert("password".into(), Value::String(p.clone()));
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Dnc {
                tag,
                domains,
                pubkey,
                resolvers,
                direct,
                tcp_resolver,
                psk,
                carrier,
                stealth,
                full_tag,
                hunt,
                scan,
                pps,
                cache,
            } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("dnc".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                obj.insert("domains".into(), json!(domains));
                obj.insert("pubkey".into(), Value::String(pubkey.clone()));
                if !resolvers.is_empty() {
                    obj.insert("resolvers".into(), json!(resolvers));
                }
                if let Some(d) = direct {
                    obj.insert("direct".into(), Value::String(d.clone()));
                }
                if let Some(t) = tcp_resolver {
                    obj.insert("tcp_resolver".into(), Value::String(t.clone()));
                }
                if let Some(p) = psk {
                    obj.insert("psk".into(), Value::String(p.clone()));
                }
                if !carrier.is_empty() && carrier != "txt" {
                    obj.insert("carrier".into(), Value::String(carrier.clone()));
                }
                if *stealth {
                    obj.insert("stealth".into(), Value::Bool(true));
                }
                if *full_tag {
                    obj.insert("full_tag".into(), Value::Bool(true));
                }
                if *hunt {
                    obj.insert("hunt".into(), Value::Bool(true));
                }
                if !scan.is_empty() {
                    obj.insert("scan".into(), json!(scan));
                }
                if (*pps - 300.0).abs() > f64::EPSILON {
                    obj.insert("pps".into(), json!(pps));
                }
                if let Some(c) = cache {
                    obj.insert("cache".into(), Value::String(c.clone()));
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Tor { tag, bridges } => {
                let mut obj = Map::new();
                obj.insert("type".into(), Value::String("tor".into()));
                obj.insert("tag".into(), Value::String(tag.clone()));
                if !bridges.is_empty() {
                    obj.insert("bridges".into(), json!(bridges));
                }
                outbounds_out.push(Value::Object(obj));
            }
            OutboundConfig::Direct { tag } => {
                outbounds_out.push(json!({
                    "type": "direct",
                    "tag": tag,
                }));
            }
            OutboundConfig::Block { .. } => {}
        }
    }
    root.insert("outbounds".into(), Value::Array(outbounds_out));

    // 5. Route
    let mut route_obj = Map::new();
    if has_tun {
        route_obj.insert("auto_detect_interface".into(), Value::Bool(true));
    }
    if emit_dns {
        route_obj.insert(
            "default_domain_resolver".into(),
            Value::String("local-dns".into()),
        );
    }

    let mut rules_out = Vec::new();
    rules_out.push(json!({ "action": "sniff" }));
    if let Some((hijack_dns, _)) = tun_inbound {
        if hijack_dns {
            rules_out.push(json!({
                "protocol": "dns",
                "action": "hijack-dns",
            }));
        }
    }

    let mut has_private_rule = false;
    for r in &cfg.route.rules {
        if r.ip_is_private {
            has_private_rule = true;
        }
        let mut robj = Map::new();
        if !r.domain.is_empty() {
            robj.insert("domain".into(), json!(r.domain));
        }
        if !r.domain_suffix.is_empty() {
            robj.insert("domain_suffix".into(), json!(r.domain_suffix));
        }
        if !r.domain_keyword.is_empty() {
            robj.insert("domain_keyword".into(), json!(r.domain_keyword));
        }
        if !r.ip_cidr.is_empty() {
            robj.insert("ip_cidr".into(), json!(r.ip_cidr));
        }
        if r.ip_is_private {
            robj.insert("ip_is_private".into(), Value::Bool(true));
        }
        if !r.port.is_empty() {
            robj.insert("port".into(), json!(r.port));
        }
        if !r.rule_set.is_empty() {
            robj.insert("rule_set".into(), json!(r.rule_set));
        }
        if block_tags.contains(r.outbound.as_str()) {
            robj.insert("action".into(), Value::String("reject".into()));
        } else {
            robj.insert("action".into(), Value::String("route".into()));
            robj.insert("outbound".into(), Value::String(r.outbound.clone()));
        }
        rules_out.push(Value::Object(robj));
    }

    if cfg.route.bypass_lan && !has_private_rule {
        if let Some(dtag) = direct_tag {
            rules_out.push(json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": dtag,
            }));
        }
    }

    route_obj.insert("rules".into(), Value::Array(rules_out));

    if !cfg.route.rule_sets.is_empty() {
        let mut rs_out = Vec::with_capacity(cfg.route.rule_sets.len());
        for rs in &cfg.route.rule_sets {
            match rs {
                RuleSetConfig::Remote {
                    tag,
                    format,
                    url,
                    download_detour,
                } => {
                    let mut rso = Map::new();
                    rso.insert("type".into(), Value::String("remote".into()));
                    rso.insert("tag".into(), Value::String(tag.clone()));
                    rso.insert("format".into(), Value::String(format.clone()));
                    rso.insert("url".into(), Value::String(url.clone()));
                    if let Some(detour) = download_detour {
                        rso.insert("download_detour".into(), Value::String(detour.clone()));
                    }
                    rs_out.push(Value::Object(rso));
                }
                RuleSetConfig::Local { tag, format, path } => {
                    rs_out.push(json!({
                        "type": "local",
                        "tag": tag,
                        "format": format,
                        "path": path,
                    }));
                }
            }
        }
        route_obj.insert("rule_set".into(), Value::Array(rs_out));
    }

    route_obj.insert(
        "final".into(),
        Value::String(cfg.route.final_outbound.clone()),
    );
    root.insert("route".into(), Value::Object(route_obj));

    Value::Object(root)
}

/// Serialize a `CoreConfig` as pretty-printed `sing-box` JSON.
pub fn to_singbox_json_pretty(cfg: &CoreConfig) -> Result<String> {
    serde_json::to_string_pretty(&to_singbox_json(cfg)).context("serializing sing-box JSON config")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyLink;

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
            InboundConfig::Tun {
                address, prefix, ..
            } => {
                assert_eq!(*address, Ipv4Addr::new(172, 18, 0, 1));
                assert_eq!(*prefix, 30);
            }
            _ => panic!("expected tun inbound"),
        }
        match &cfg.route.rule_sets[0] {
            RuleSetConfig::Remote {
                tag,
                download_detour,
                ..
            } => {
                assert_eq!(tag, "geoip-local");
                assert_eq!(download_detour.as_deref(), Some("proxy-out"));
            }
            _ => panic!("expected remote rule_set"),
        }
    }

    #[test]
    fn gen_config_vless_reality_tun_is_valid_singbox_and_roundtrips() {
        let link = ProxyLink::parse(
            "vless://00000000-0000-4000-8000-000000000001@proxy.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=firefox&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234abcd&type=tcp#Demo",
        )
        .unwrap();
        let cfg = CoreConfig::from_proxy_link(
            &link,
            Some("127.0.0.1:1080".parse().unwrap()),
            Some("127.0.0.1:8080".parse().unwrap()),
            None,
            true,
            "rcore0".into(),
            true,
        )
        .unwrap();

        let text = to_singbox_json_pretty(&cfg).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();

        // Check sing-box schema compliance
        assert_eq!(v["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(v["inbounds"][0]["listen_port"], 1080);
        assert_eq!(v["inbounds"][2]["type"], "tun");
        assert_eq!(v["inbounds"][2]["address"][0], "172.19.0.1/30");
        assert!(v["inbounds"][2].get("prefix").is_none());
        assert_eq!(v["outbounds"][0]["server_port"], 443);
        assert!(v["outbounds"][0].get("port").is_none());
        assert!(v["outbounds"][0].get("transport").is_none());
        assert_eq!(v["outbounds"][0]["tls"]["enabled"], true);
        assert_eq!(v["outbounds"][0]["tls"]["server_name"], "www.example.com");
        assert_eq!(v["outbounds"][0]["tls"]["utls"]["enabled"], true);
        assert_eq!(v["outbounds"][0]["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(v["outbounds"][0]["tls"]["reality"]["enabled"], true);
        assert_eq!(v["outbounds"].as_array().unwrap().len(), 2); // proxy + direct (no block)
        assert_eq!(v["route"]["auto_detect_interface"], true);
        assert_eq!(v["route"]["default_domain_resolver"], "local-dns");
        assert!(v["route"].get("bypass_lan").is_none());

        // Must parse back cleanly via strict sing-box parser
        let reparsed = parse_json_config(&text).unwrap();
        assert_eq!(reparsed.inbounds.len(), 3);
        match &reparsed.outbounds[0] {
            OutboundConfig::Vless {
                server,
                port,
                flow,
                tls:
                    SecurityConfig::Reality {
                        sni,
                        short_id,
                        fingerprint,
                        ..
                    },
                transport: TransportConfig::Tcp,
                ..
            } => {
                assert_eq!(server, "proxy.example.com");
                assert_eq!(*port, 443);
                assert_eq!(flow, "xtls-rprx-vision");
                assert_eq!(sni, "www.example.com");
                assert_eq!(short_id, "1234abcd");
                assert_eq!(fingerprint, "firefox");
            }
            other => panic!("unexpected outbound: {other:?}"),
        }
    }

    #[test]
    fn gen_config_ws_and_grpc_transports_match_singbox_schema() {
        let ws_link = ProxyLink::parse(
            "vless://00000000-0000-4000-8000-000000000001@cdn.example.com:443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fvless#WS",
        )
        .unwrap();
        let cfg = CoreConfig::from_proxy_link(
            &ws_link,
            Some("127.0.0.1:1080".parse().unwrap()),
            None,
            None,
            false,
            "rcore0".into(),
            true,
        )
        .unwrap();

        let text = to_singbox_json_pretty(&cfg).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["outbounds"][0]["transport"]["type"], "ws");
        assert_eq!(v["outbounds"][0]["transport"]["path"], "/vless");
        assert_eq!(
            v["outbounds"][0]["transport"]["headers"]["Host"],
            "ws.example.com"
        );
        assert!(v["outbounds"][0]["transport"].get("host").is_none());
        assert!(v.get("dns").is_none());

        let reparsed = parse_json_config(&text).unwrap();
        match &reparsed.outbounds[0] {
            OutboundConfig::Vless {
                transport: TransportConfig::Ws { host, path },
                ..
            } => {
                assert_eq!(host, "ws.example.com");
                assert_eq!(path, "/vless");
            }
            other => panic!("expected ws transport, got {other:?}"),
        }
    }

    #[test]
    fn rejects_non_singbox_native_json_configs() {
        let cases = [
            // listen with port instead of listen + listen_port
            r#"{"inbounds":[{"type":"socks","listen":"127.0.0.1:1080"}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // inbound auth instead of users
            r#"{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":1080,"auth":{"username":"u","password":"p"}}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // outbound port instead of server_port
            r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"proxy.example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001"}]}"#,
            // rcore native tls.type / sni
            r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"proxy.example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"type":"tls","sni":"proxy.example.com"}}]}"#,
            // transport type "tcp" (invalid in sing-box)
            r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"proxy.example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","transport":{"type":"tcp"}}]}"#,
            // ws transport with top-level "host" instead of headers.Host
            r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"proxy.example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","transport":{"type":"ws","host":"ws.example.com","path":"/ws"}}]}"#,
            // rcore native tun fields
            r#"{"inbounds":[{"type":"tun","address":"172.19.0.1","prefix":30}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // tun bare IP without CIDR prefix
            r#"{"inbounds":[{"type":"tun","address":["172.19.0.1"]}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // rcore native route.bypass_lan / rule_sets
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"bypass_lan":true,"final":"direct"}}"#,
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_sets":[],"final":"direct"}}"#,
            // rcore native dns.local_domains
            r#"{"dns":{"local_domains":["example.com"]},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // rcore native log.format / log.level = "off"
            r#"{"log":{"format":"json"},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            r#"{"log":{"level":"off"},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
            // unknown top-level key
            r#"{"not_a_singbox_key":123,"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        ];

        for (i, case) in cases.iter().enumerate() {
            assert!(
                parse_json_config(case).is_err(),
                "expected non-sing-box case #{i} to be rejected: {case}"
            );
        }
    }

    #[test]
    fn resolves_singbox_selector_urltest_and_dns_outbounds() {
        let json = r#"{
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "proxy",
                    "outbounds": ["auto", "node-1", "node-2"],
                    "default": "node-2"
                },
                {
                    "type": "urltest",
                    "tag": "auto",
                    "outbounds": ["node-1", "node-2"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": "3m"
                },
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "n1.example.com",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000001"
                },
                {
                    "type": "vless",
                    "tag": "node-2",
                    "server": "n2.example.com",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000002"
                },
                { "type": "direct", "tag": "direct" },
                { "type": "dns", "tag": "dns-out" }
            ],
            "route": {
                "rules": [
                    { "protocol": "dns", "outbound": "dns-out" },
                    { "domain_suffix": ["example.org"], "outbound": "auto" }
                ],
                "final": "proxy"
            }
        }"#;

        let cfg = parse_json_config(json).unwrap();
        assert_eq!(cfg.route.final_outbound, "node-2");
        assert_eq!(cfg.route.rules.len(), 1);
        assert_eq!(cfg.route.rules[0].outbound, "node-1");
    }

    #[test]
    fn roundtrips_trojan_and_shadowsocks_singbox_json() {
        let json = r#"{
            "outbounds": [
                {
                    "type": "trojan",
                    "tag": "tr-out",
                    "server": "trojan.example.com",
                    "server_port": 443,
                    "password": "secret-password",
                    "tls": {
                        "enabled": true,
                        "server_name": "cdn.example.com"
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/trojan"
                    }
                },
                {
                    "type": "shadowsocks",
                    "tag": "ss-out",
                    "server": "ss.example.com",
                    "server_port": 8388,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "EREREREREREREREREREREQ=="
                },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "tr-out" }
        }"#;

        let cfg = parse_json_config(json).unwrap();
        let emitted = to_singbox_json_pretty(&cfg).unwrap();
        let reparsed = parse_json_config(&emitted).unwrap();
        assert!(matches!(
            &reparsed.outbounds[0],
            OutboundConfig::Trojan { tag, server, port: 443, password, .. }
            if tag == "tr-out" && server == "trojan.example.com" && password == "secret-password"
        ));
        assert!(matches!(
            &reparsed.outbounds[1],
            OutboundConfig::Shadowsocks { tag, server, port: 8388, method, .. }
            if tag == "ss-out" && server == "ss.example.com" && method == "2022-blake3-aes-128-gcm"
        ));
    }

    #[test]
    fn parses_wireguard_outbound_and_singbox_1_11_endpoint() {
        let priv_b64 = "ERERERERERERERERERERERERERERERERERERERERERE=";
        let pub_b64 = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";

        // 1. Legacy/outbound format
        let ob_json = format!(
            r#"{{
                "outbounds": [
                    {{
                        "type": "wireguard",
                        "tag": "wg-out",
                        "server": "wg.example.com",
                        "server_port": 51820,
                        "local_address": ["10.0.0.2/32", "fd00::2/128"],
                        "private_key": "{priv_b64}",
                        "peer_public_key": "{pub_b64}",
                        "reserved": [1, 2, 3],
                        "mtu": 1280
                    }},
                    {{ "type": "direct", "tag": "direct" }}
                ],
                "route": {{ "final": "wg-out" }}
            }}"#
        );
        let cfg = parse_json_config(&ob_json).unwrap();
        let emitted = to_singbox_json_pretty(&cfg).unwrap();
        let reparsed = parse_json_config(&emitted).unwrap();
        assert!(matches!(
            &reparsed.outbounds[0],
            OutboundConfig::WireGuard { tag, server, port: 51820, reserved: [1, 2, 3], mtu: 1280, .. }
            if tag == "wg-out" && server == "wg.example.com"
        ));

        // 2. sing-box 1.11+ `endpoints` format
        let ep_json = format!(
            r#"{{
                "endpoints": [
                    {{
                        "type": "wireguard",
                        "tag": "wg-ep",
                        "address": ["172.16.0.2/32"],
                        "private_key": "{priv_b64}",
                        "mtu": 1280,
                        "peers": [
                            {{
                                "address": "warp.example.com",
                                "port": 2408,
                                "public_key": "{pub_b64}",
                                "reserved": [9, 8, 7],
                                "persistent_keepalive_interval": 25
                            }}
                        ]
                    }}
                ],
                "outbounds": [
                    {{ "type": "direct", "tag": "direct" }}
                ],
                "route": {{ "final": "wg-ep" }}
            }}"#
        );
        let cfg2 = parse_json_config(&ep_json).unwrap();
        assert_eq!(cfg2.route.final_outbound, "wg-ep");
        assert!(matches!(
            &cfg2.outbounds[0],
            OutboundConfig::WireGuard { tag, server, port: 2408, reserved: [9, 8, 7], .. }
            if tag == "wg-ep" && server == "warp.example.com"
        ));
    }

    #[test]
    fn roundtrips_hysteria2_singbox_json() {
        let json = r#"{
            "outbounds": [
                {
                    "type": "hysteria2",
                    "tag": "hy2-out",
                    "server": "hy2.example.com",
                    "server_port": 8443,
                    "password": "hy2-password",
                    "up_mbps": 50,
                    "down_mbps": 200,
                    "obfs": {
                        "type": "salamander",
                        "password": "obfs-password"
                    },
                    "tls": {
                        "enabled": true,
                        "server_name": "cdn.example.com",
                        "insecure": true,
                        "alpn": ["h3"]
                    }
                },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "hy2-out" }
        }"#;

        let cfg = parse_json_config(json).unwrap();
        let emitted = to_singbox_json_pretty(&cfg).unwrap();
        let reparsed = parse_json_config(&emitted).unwrap();
        assert!(matches!(
            &reparsed.outbounds[0],
            OutboundConfig::Hysteria2 {
                tag,
                server,
                port: 8443,
                password,
                sni,
                allow_insecure: true,
                obfs_salamander: Some(obfs),
                up_mbps: 50,
                down_mbps: 200,
                ..
            }
            if tag == "hy2-out"
                && server == "hy2.example.com"
                && password == "hy2-password"
                && sni == "cdn.example.com"
                && obfs == "obfs-password"
        ));
    }
}

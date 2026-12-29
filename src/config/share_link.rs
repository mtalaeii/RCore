//! Unified share-link parser for `vmess://` (v2rayN JSON), `vless://`,
//! `trojan://`, `ss://` (SIP002, legacy Base64, and Shadowsocks 2022),
//! `wg://` / `wireguard://`, and `hy2://` / `hysteria2://`.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use url::Url;
use uuid::Uuid;

use crate::config::vmess_link::VmessConfig;
use crate::config::OutboundConfig;
use crate::outbound::shadowsocks::SsMethod;
use crate::transport::{SecurityConfig, TransportConfig};

#[derive(Debug, Clone)]
pub struct VlessConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub uuid: Uuid,
    #[allow(dead_code)]
    pub encryption: String,
    pub flow: String,
    pub network: String,
    pub host: String,
    pub path: String,
    pub service_name: String,
    pub security: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub allow_insecure: bool,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 percent-decoding that preserves literal `+` characters (critical for
/// Base64 Shadowsocks 2022 PSKs and Trojan passwords).
fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

impl VlessConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        if !link.starts_with("vless://") {
            bail!("VLESS link must start with vless://");
        }
        let u = Url::parse(link).context("invalid vless:// URI")?;
        let uuid_str = u.username();
        if uuid_str.is_empty() {
            bail!("vless:// link missing UUID");
        }
        let uuid = Uuid::parse_str(uuid_str).context("invalid UUID in vless:// link")?;
        let address = u
            .host_str()
            .ok_or_else(|| anyhow!("vless:// link missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port().unwrap_or(443);
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let network = {
            let t = get("type").to_ascii_lowercase();
            if t.is_empty() { "tcp".into() } else { t }
        };
        let security = {
            let s = get("security").to_ascii_lowercase();
            if s.is_empty() { "none".into() } else { s }
        };
        let encryption = {
            let e = get("encryption").to_ascii_lowercase();
            if e.is_empty() { "none".into() } else { e }
        };
        let alpn = get("alpn")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let allow_insecure = matches!(
            get("allowinsecure").as_str(),
            "1" | "true" | "yes"
        ) || matches!(get("insecure").as_str(), "1" | "true" | "yes");

        let service_name = {
            let sn = get("servicename");
            if sn.is_empty() { get("path") } else { sn }
        };

        Ok(Self {
            name,
            address,
            port,
            uuid,
            encryption,
            flow: get("flow"),
            network,
            host: get("host"),
            path: get("path"),
            service_name,
            security,
            sni: get("sni"),
            alpn,
            fingerprint: get("fp"),
            public_key: get("pbk"),
            short_id: get("sid"),
            allow_insecure,
        })
    }

    pub fn to_security_config(&self) -> Result<SecurityConfig> {
        match self.security.as_str() {
            "" | "none" => Ok(SecurityConfig::None),
            "tls" => Ok(SecurityConfig::Tls {
                sni: self.sni.clone(),
                alpn: self.alpn.clone(),
                allow_insecure: self.allow_insecure,
            }),
            "reality" => {
                if self.public_key.is_empty() {
                    bail!("VLESS REALITY link missing `pbk` (public key)");
                }
                Ok(SecurityConfig::Reality {
                    sni: self.sni.clone(),
                    public_key: self.public_key.clone(),
                    short_id: self.short_id.clone(),
                    alpn: self.alpn.clone(),
                    fingerprint: self.fingerprint.clone(),
                })
            }
            other => bail!("unsupported VLESS security '{other}'"),
        }
    }

    pub fn to_transport_config(&self) -> Result<TransportConfig> {
        match self.network.as_str() {
            "" | "tcp" | "raw" => Ok(TransportConfig::Tcp),
            "ws" | "websocket" => Ok(TransportConfig::Ws {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "httpupgrade" => Ok(TransportConfig::HttpUpgrade {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "grpc" => Ok(TransportConfig::Grpc {
                service_name: self.service_name.clone(),
            }),
            other => bail!("unsupported VLESS transport '{other}'"),
        }
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : vless");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  UUID       : {}", self.uuid);
        println!("  Flow       : {}", dash(&self.flow));
        println!("  Network    : {}", self.network);
        println!("  Host/Path  : {} {}", dash(&self.host), dash(&self.path));
        if !self.service_name.is_empty() && self.network == "grpc" {
            println!("  gRPC Svc   : {}", self.service_name);
        }
        println!("  Security   : {}", self.security);
        println!(
            "  SNI/ALPN/FP: {} / {} / {}",
            dash(&self.sni),
            if self.alpn.is_empty() { "-".into() } else { self.alpn.join(",") },
            dash(&self.fingerprint)
        );
        if self.security == "reality" {
            println!("  REALITY pbk: {}", dash(&self.public_key));
            println!("  REALITY sid: {}", dash(&self.short_id));
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrojanConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub password: String,
    pub network: String,
    pub host: String,
    pub path: String,
    pub service_name: String,
    pub security: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub allow_insecure: bool,
}

impl TrojanConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        if !link.starts_with("trojan://") {
            bail!("Trojan link must start with trojan://");
        }
        let u = Url::parse(link).context("invalid trojan:// URI")?;
        let password = match u.password() {
            Some(p) => format!(
                "{}:{}",
                percent_decode_str(u.username()),
                percent_decode_str(p)
            ),
            None => percent_decode_str(u.username()),
        };
        if password.is_empty() {
            bail!("trojan:// link missing password");
        }
        let address = u
            .host_str()
            .ok_or_else(|| anyhow!("trojan:// link missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port().unwrap_or(443);
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let network = {
            let t = get("type").to_ascii_lowercase();
            if t.is_empty() { "tcp".into() } else { t }
        };
        let security = {
            let s = get("security").to_ascii_lowercase();
            if s.is_empty() { "tls".into() } else { s }
        };
        let sni = {
            let s = get("sni");
            if s.is_empty() { get("peer") } else { s }
        };
        let alpn = get("alpn")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let allow_insecure = matches!(
            get("allowinsecure").as_str(),
            "1" | "true" | "yes"
        ) || matches!(get("insecure").as_str(), "1" | "true" | "yes");

        let service_name = {
            let sn = get("servicename");
            if sn.is_empty() { get("path") } else { sn }
        };

        Ok(Self {
            name,
            address,
            port,
            password,
            network,
            host: get("host"),
            path: get("path"),
            service_name,
            security,
            sni,
            alpn,
            fingerprint: get("fp"),
            public_key: get("pbk"),
            short_id: get("sid"),
            allow_insecure,
        })
    }

    pub fn to_security_config(&self) -> Result<SecurityConfig> {
        match self.security.as_str() {
            "none" => Ok(SecurityConfig::None),
            "" | "tls" => Ok(SecurityConfig::Tls {
                sni: self.sni.clone(),
                alpn: self.alpn.clone(),
                allow_insecure: self.allow_insecure,
            }),
            "reality" => {
                if self.public_key.is_empty() {
                    bail!("Trojan REALITY link missing `pbk` (public key)");
                }
                Ok(SecurityConfig::Reality {
                    sni: self.sni.clone(),
                    public_key: self.public_key.clone(),
                    short_id: self.short_id.clone(),
                    alpn: self.alpn.clone(),
                    fingerprint: self.fingerprint.clone(),
                })
            }
            other => bail!("unsupported Trojan security '{other}'"),
        }
    }

    pub fn to_transport_config(&self) -> Result<TransportConfig> {
        match self.network.as_str() {
            "" | "tcp" | "raw" => Ok(TransportConfig::Tcp),
            "ws" | "websocket" => Ok(TransportConfig::Ws {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "httpupgrade" => Ok(TransportConfig::HttpUpgrade {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "grpc" => Ok(TransportConfig::Grpc {
                service_name: self.service_name.clone(),
            }),
            other => bail!("unsupported Trojan transport '{other}'"),
        }
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : trojan");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  Password   : {}", self.password);
        println!("  Network    : {}", self.network);
        println!("  Host/Path  : {} {}", dash(&self.host), dash(&self.path));
        if !self.service_name.is_empty() && self.network == "grpc" {
            println!("  gRPC Svc   : {}", self.service_name);
        }
        println!("  Security   : {}", self.security);
        println!(
            "  SNI/ALPN/FP: {} / {} / {}",
            dash(&self.sni),
            if self.alpn.is_empty() { "-".into() } else { self.alpn.join(",") },
            dash(&self.fingerprint)
        );
        if self.security == "reality" {
            println!("  REALITY pbk: {}", dash(&self.public_key));
            println!("  REALITY sid: {}", dash(&self.short_id));
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShadowsocksConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

fn decode_b64_utf8(s: &str) -> Result<String> {
    let t = s.trim();
    let bytes = STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .context("invalid Base64 in ss:// link")?;
    String::from_utf8(bytes).context("ss:// Base64 payload is not valid UTF-8")
}

fn split_host_port(authority: &str) -> Result<(String, u16)> {
    let authority = authority.trim().trim_end_matches('/');
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host in ss:// link '{authority}'"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("ss:// link missing port in '{authority}'"))?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port '{port_str}' in ss:// link"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("ss:// link missing host:port in '{authority}'"))?;
    if host.is_empty() {
        bail!("ss:// link missing host");
    }
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port '{port_str}' in ss:// link"))?;
    Ok((host.to_string(), port))
}

impl ShadowsocksConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let rest = link
            .trim()
            .strip_prefix("ss://")
            .ok_or_else(|| anyhow!("Shadowsocks link must start with ss://"))?;

        let (without_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let name = frag.map(percent_decode_str).unwrap_or_default();

        let (main_part, query_opt) = match without_frag.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (without_frag, None),
        };
        if let Some(q) = query_opt {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                if k.eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                    bail!("ss:// SIP003 plugin '{}' is not supported", v.trim());
                }
            }
        }

        let (method, password, address, port) = if let Some((userinfo, host_port)) =
            main_part.rsplit_once('@')
        {
            // SIP002: either `ss://method:pass@host:port` (common for SS-2022) or `ss://b64(method:pass)@host:port`
            let (m, p) = if let Some((left, right)) = userinfo.split_once(':') {
                if SsMethod::parse(left).is_ok() {
                    (left.trim().to_string(), percent_decode_str(right))
                } else {
                    let dec = decode_b64_utf8(&percent_decode_str(userinfo))?;
                    let (dm, dp) = dec
                        .split_once(':')
                        .ok_or_else(|| anyhow!("ss:// userinfo missing ':' separator"))?;
                    (dm.trim().to_string(), dp.to_string())
                }
            } else {
                let dec = decode_b64_utf8(&percent_decode_str(userinfo))?;
                let (dm, dp) = dec
                    .split_once(':')
                    .ok_or_else(|| anyhow!("ss:// userinfo missing ':' separator"))?;
                (dm.trim().to_string(), dp.to_string())
            };
            let (h, pt) = split_host_port(host_port)?;
            (m, p, h, pt)
        } else {
            // Legacy all-Base64: `ss://b64(method:password@host:port)`
            let dec = decode_b64_utf8(main_part.trim_end_matches('/'))?;
            let (userinfo, host_port) = dec
                .rsplit_once('@')
                .ok_or_else(|| anyhow!("legacy ss:// payload missing '@' separator"))?;
            let (m, p) = userinfo
                .split_once(':')
                .ok_or_else(|| anyhow!("legacy ss:// payload missing ':' separator"))?;
            let (h, pt) = split_host_port(host_port)?;
            (m.trim().to_string(), p.to_string(), h, pt)
        };

        let parsed_method = SsMethod::parse(&method)?;
        Ok(Self {
            name,
            address,
            port,
            method: parsed_method.canonical_name().to_string(),
            password,
        })
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : shadowsocks");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  Method     : {}", self.method);
        println!("  Password   : {}", self.password);
    }
}

#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub private_key: String,
    pub peer_public_key: String,
    pub pre_shared_key: Option<String>,
    pub reserved: [u8; 3],
    pub local_address: Vec<String>,
    pub mtu: u16,
    pub keepalive: u64,
}

pub fn parse_wg_reserved_str(s: &str) -> Result<[u8; 3]> {
    let t = s.trim();
    if t.is_empty() {
        return Ok([0, 0, 0]);
    }
    if t.contains(',') {
        let parts: Vec<&str> = t.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            bail!("WireGuard reserved must have 3 comma-separated bytes (got '{t}')");
        }
        let mut out = [0u8; 3];
        for (i, p) in parts.iter().enumerate() {
            out[i] = p
                .parse::<u8>()
                .with_context(|| format!("invalid byte '{p}' in WireGuard reserved '{t}'"))?;
        }
        return Ok(out);
    }
    let bytes = STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .with_context(|| format!("invalid WireGuard reserved '{t}' (expected 3 comma bytes or 3-byte Base64)"))?;
    if bytes.len() != 3 {
        bail!("WireGuard reserved Base64 decoded to {} bytes (expected 3)", bytes.len());
    }
    Ok([bytes[0], bytes[1], bytes[2]])
}

impl WireGuardConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        let normalized = if let Some(rest) = trimmed.strip_prefix("wg://") {
            format!("wireguard://{rest}")
        } else if trimmed.starts_with("wireguard://") {
            trimmed.to_string()
        } else {
            bail!("WireGuard link must start with wireguard:// or wg://");
        };

        let u = Url::parse(&normalized).context("invalid wireguard:// URI")?;
        let private_key = percent_decode_str(u.username());
        if private_key.is_empty() {
            bail!("wireguard:// link missing private key in userinfo");
        }
        let address = u
            .host_str()
            .ok_or_else(|| anyhow!("wireguard:// link missing endpoint host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port().unwrap_or(51820);
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let peer_public_key = {
            let pk = get("publickey");
            if !pk.is_empty() {
                pk
            } else {
                let pbk = get("pbk");
                if !pbk.is_empty() { pbk } else { get("peer_public_key") }
            }
        };
        if peer_public_key.is_empty() {
            bail!("wireguard:// link missing `publickey` query parameter");
        }

        let pre_shared_key = {
            let p1 = get("presharedkey");
            let p = if !p1.is_empty() {
                p1
            } else {
                let p2 = get("psk");
                if !p2.is_empty() { p2 } else { get("pre_shared_key") }
            };
            (!p.is_empty()).then_some(p)
        };

        let addr_raw = {
            let a = get("address");
            if !a.is_empty() { a } else { get("local_address") }
        };
        let local_address: Vec<String> = addr_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let local_address = if local_address.is_empty() {
            vec!["10.0.0.2/32".into()]
        } else {
            local_address
        };

        let reserved = parse_wg_reserved_str(&get("reserved"))?;
        let mtu: u16 = {
            let m = get("mtu");
            if m.is_empty() {
                1408
            } else {
                m.parse().with_context(|| format!("invalid WireGuard mtu '{m}'"))?
            }
        };
        let keepalive: u64 = {
            let k = get("keepalive");
            if k.is_empty() {
                25
            } else {
                k.parse().with_context(|| format!("invalid WireGuard keepalive '{k}'"))?
            }
        };

        // Validate keys early
        let _ = crate::outbound::wireguard::noise::decode_wg_key(&private_key, "private_key")?;
        let _ = crate::outbound::wireguard::noise::decode_wg_key(&peer_public_key, "peer_public_key")?;
        if let Some(ref psk) = pre_shared_key {
            let _ = crate::outbound::wireguard::noise::decode_wg_key(psk, "pre_shared_key")?;
        }
        let _ = crate::outbound::wireguard::WgLocalAddrs::parse_list(&local_address)?;

        Ok(Self {
            name,
            address,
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

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : wireguard");
        println!("  Endpoint   : {}:{}", self.address, self.port);
        println!("  Local Addr : {}", self.local_address.join(", "));
        println!("  Peer PubKey: {}", self.peer_public_key);
        println!(
            "  PSK        : {}",
            if self.pre_shared_key.is_some() { "configured" } else { "-" }
        );
        if self.reserved != [0, 0, 0] {
            println!("  Reserved   : {:?}", self.reserved);
        }
        println!("  MTU        : {}", self.mtu);
    }
}

#[derive(Debug, Clone)]
pub struct Hysteria2Config {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub allow_insecure: bool,
    pub obfs_salamander: Option<String>,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

impl Hysteria2Config {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        let normalized = if let Some(rest) = trimmed.strip_prefix("hy2://") {
            format!("hysteria2://{rest}")
        } else if trimmed.starts_with("hysteria2://") {
            trimmed.to_string()
        } else {
            bail!("Hysteria2 link must start with hysteria2:// or hy2://");
        };

        let u = Url::parse(&normalized).context("invalid hysteria2:// URI")?;
        let password = match u.password() {
            Some(p) => format!(
                "{}:{}",
                percent_decode_str(u.username()),
                percent_decode_str(p)
            ),
            None => percent_decode_str(u.username()),
        };
        if password.is_empty() {
            bail!("hysteria2:// link missing auth password");
        }
        let address = u
            .host_str()
            .ok_or_else(|| anyhow!("hysteria2:// link missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port().unwrap_or(443);
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let sni = get("sni");
        let alpn: Vec<String> = get("alpn")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let allow_insecure = matches!(
            get("insecure").as_str(),
            "1" | "true" | "yes"
        ) || matches!(get("allowinsecure").as_str(), "1" | "true" | "yes");

        let obfs = get("obfs").to_ascii_lowercase();
        let obfs_salamander = if obfs.is_empty() || obfs == "none" {
            None
        } else if obfs == "salamander" {
            let pw = get("obfs-password");
            if pw.is_empty() {
                bail!("hysteria2:// link has obfs=salamander but missing obfs-password");
            }
            Some(pw)
        } else {
            bail!("unsupported Hysteria2 obfs type '{obfs}' (supported: salamander)");
        };

        let up_mbps: u64 = get("upmbps").parse().unwrap_or(0);
        let down_mbps: u64 = get("downmbps").parse().unwrap_or(0);

        Ok(Self {
            name,
            address,
            port,
            password,
            sni,
            alpn,
            allow_insecure,
            obfs_salamander,
            up_mbps,
            down_mbps,
        })
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : hysteria2");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  Password   : {}", self.password);
        println!(
            "  SNI/ALPN   : {} / {}",
            dash(&self.sni),
            if self.alpn.is_empty() { "h3".into() } else { self.alpn.join(",") }
        );
        println!("  Insecure   : {}", self.allow_insecure);
        println!(
            "  Obfs       : {}",
            if self.obfs_salamander.is_some() { "salamander" } else { "none" }
        );
    }
}

#[derive(Debug, Clone)]
pub enum ProxyLink {
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Trojan(TrojanConfig),
    Shadowsocks(ShadowsocksConfig),
    WireGuard(WireGuardConfig),
    Hysteria2(Hysteria2Config),
}

impl ProxyLink {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        if trimmed.starts_with("vmess://") {
            Ok(Self::Vmess(VmessConfig::parse(trimmed)?))
        } else if trimmed.starts_with("vless://") {
            Ok(Self::Vless(VlessConfig::parse(trimmed)?))
        } else if trimmed.starts_with("trojan://") {
            Ok(Self::Trojan(TrojanConfig::parse(trimmed)?))
        } else if trimmed.starts_with("ss://") {
            Ok(Self::Shadowsocks(ShadowsocksConfig::parse(trimmed)?))
        } else if trimmed.starts_with("wireguard://") || trimmed.starts_with("wg://") {
            Ok(Self::WireGuard(WireGuardConfig::parse(trimmed)?))
        } else if trimmed.starts_with("hysteria2://") || trimmed.starts_with("hy2://") {
            Ok(Self::Hysteria2(Hysteria2Config::parse(trimmed)?))
        } else {
            bail!("unsupported share link (expected vmess://, vless://, trojan://, ss://, wireguard://, or hy2://)")
        }
    }

    pub fn is_share_link(s: &str) -> bool {
        let t = s.trim();
        t.starts_with("vmess://")
            || t.starts_with("vless://")
            || t.starts_with("trojan://")
            || t.starts_with("ss://")
            || t.starts_with("wireguard://")
            || t.starts_with("wg://")
            || t.starts_with("hysteria2://")
            || t.starts_with("hy2://")
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Vmess(c) => &c.name,
            Self::Vless(c) => &c.name,
            Self::Trojan(c) => &c.name,
            Self::Shadowsocks(c) => &c.name,
            Self::WireGuard(c) => &c.name,
            Self::Hysteria2(c) => &c.name,
        }
    }

    pub fn address(&self) -> &str {
        match self {
            Self::Vmess(c) => &c.address,
            Self::Vless(c) => &c.address,
            Self::Trojan(c) => &c.address,
            Self::Shadowsocks(c) => &c.address,
            Self::WireGuard(c) => &c.address,
            Self::Hysteria2(c) => &c.address,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Vmess(c) => c.port,
            Self::Vless(c) => c.port,
            Self::Trojan(c) => c.port,
            Self::Shadowsocks(c) => c.port,
            Self::WireGuard(c) => c.port,
            Self::Hysteria2(c) => c.port,
        }
    }

    pub fn print_info(&self) {
        match self {
            Self::Vmess(c) => c.print_info(),
            Self::Vless(c) => c.print_info(),
            Self::Trojan(c) => c.print_info(),
            Self::Shadowsocks(c) => c.print_info(),
            Self::WireGuard(c) => c.print_info(),
            Self::Hysteria2(c) => c.print_info(),
        }
    }

    pub fn to_outbound_config(&self, tag: &str) -> Result<OutboundConfig> {
        match self {
            Self::Vmess(c) => {
                if c.alter_id != 0 {
                    bail!("vmess alterId={} not supported (only AEAD alterId=0)", c.alter_id);
                }
                let tls = match c.tls.as_str() {
                    "" | "none" => SecurityConfig::None,
                    "tls" => SecurityConfig::Tls {
                        sni: if !c.sni.is_empty() { c.sni.clone() } else { c.host.clone() },
                        alpn: c
                            .alpn
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                        allow_insecure: false,
                    },
                    other => bail!("unsupported vmess tls '{other}'"),
                };
                let transport = match c.network.as_str() {
                    "" | "tcp" => TransportConfig::Tcp,
                    "ws" | "websocket" => TransportConfig::Ws {
                        host: c.host.clone(),
                        path: c.path.clone(),
                    },
                    "httpupgrade" => TransportConfig::HttpUpgrade {
                        host: c.host.clone(),
                        path: c.path.clone(),
                    },
                    "grpc" => TransportConfig::Grpc {
                        service_name: c.path.clone(),
                    },
                    other => bail!("unsupported vmess transport '{other}'"),
                };
                Ok(OutboundConfig::Vmess {
                    tag: tag.into(),
                    server: c.address.clone(),
                    port: c.port,
                    uuid: c.uuid.to_string(),
                    alter_id: c.alter_id,
                    security: c.security.clone(),
                    tls,
                    transport,
                })
            }
            Self::Vless(c) => Ok(OutboundConfig::Vless {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                uuid: c.uuid.to_string(),
                flow: c.flow.clone(),
                tls: c.to_security_config()?,
                transport: c.to_transport_config()?,
            }),
            Self::Trojan(c) => Ok(OutboundConfig::Trojan {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                password: c.password.clone(),
                tls: c.to_security_config()?,
                transport: c.to_transport_config()?,
            }),
            Self::Shadowsocks(c) => Ok(OutboundConfig::Shadowsocks {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                method: c.method.clone(),
                password: c.password.clone(),
            }),
            Self::WireGuard(c) => Ok(OutboundConfig::WireGuard {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                private_key: c.private_key.clone(),
                peer_public_key: c.peer_public_key.clone(),
                pre_shared_key: c.pre_shared_key.clone(),
                reserved: c.reserved,
                local_address: c.local_address.clone(),
                mtu: c.mtu,
                keepalive: c.keepalive,
            }),
            Self::Hysteria2(c) => Ok(OutboundConfig::Hysteria2 {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                password: c.password.clone(),
                sni: c.sni.clone(),
                alpn: c.alpn.clone(),
                allow_insecure: c.allow_insecure,
                obfs_salamander: c.obfs_salamander.clone(),
                up_mbps: c.up_mbps,
                down_mbps: c.down_mbps,
            }),
        }
    }

    pub fn from_outbound_config(ob: &OutboundConfig) -> Result<Option<Self>> {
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
                let (net, host, path) = match transport {
                    TransportConfig::Tcp => ("tcp".into(), String::new(), String::new()),
                    TransportConfig::Ws { host, path } => ("ws".into(), host.clone(), path.clone()),
                    TransportConfig::HttpUpgrade { host, path } => {
                        ("httpupgrade".into(), host.clone(), path.clone())
                    }
                    TransportConfig::Grpc { service_name } => {
                        ("grpc".into(), String::new(), service_name.clone())
                    }
                };
                let (tls_str, sni, alpn) = match tls {
                    SecurityConfig::None => (String::new(), String::new(), String::new()),
                    SecurityConfig::Tls { sni, alpn, .. } => {
                        ("tls".into(), sni.clone(), alpn.join(","))
                    }
                    SecurityConfig::Reality { sni, alpn, .. } => {
                        ("reality".into(), sni.clone(), alpn.join(","))
                    }
                };
                Ok(Some(Self::Vmess(VmessConfig {
                    name: tag.clone(),
                    address: server.clone(),
                    port: *port,
                    uuid: Uuid::parse_str(uuid).context("invalid uuid in JSON config")?,
                    alter_id: *alter_id,
                    security: security.clone(),
                    network: net,
                    header_type: "none".into(),
                    host,
                    path,
                    tls: tls_str,
                    sni,
                    alpn,
                    fingerprint: String::new(),
                })))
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
                let (net, host, path, service_name) = match transport {
                    TransportConfig::Tcp => ("tcp".into(), String::new(), String::new(), String::new()),
                    TransportConfig::Ws { host, path } => {
                        ("ws".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::HttpUpgrade { host, path } => {
                        ("httpupgrade".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::Grpc { service_name } => {
                        ("grpc".into(), String::new(), String::new(), service_name.clone())
                    }
                };
                let (sec, sni, alpn, fp, pbk, sid, insecure) = match tls {
                    SecurityConfig::None => (
                        "none".into(),
                        String::new(),
                        vec![],
                        String::new(),
                        String::new(),
                        String::new(),
                        false,
                    ),
                    SecurityConfig::Tls {
                        sni,
                        alpn,
                        allow_insecure,
                    } => (
                        "tls".into(),
                        sni.clone(),
                        alpn.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                        *allow_insecure,
                    ),
                    SecurityConfig::Reality {
                        sni,
                        public_key,
                        short_id,
                        alpn,
                        fingerprint,
                    } => (
                        "reality".into(),
                        sni.clone(),
                        alpn.clone(),
                        fingerprint.clone(),
                        public_key.clone(),
                        short_id.clone(),
                        false,
                    ),
                };
                Ok(Some(Self::Vless(VlessConfig {
                    name: tag.clone(),
                    address: server.clone(),
                    port: *port,
                    uuid: Uuid::parse_str(uuid).context("invalid uuid in JSON config")?,
                    encryption: "none".into(),
                    flow: flow.clone(),
                    network: net,
                    host,
                    path,
                    service_name,
                    security: sec,
                    sni,
                    alpn,
                    fingerprint: fp,
                    public_key: pbk,
                    short_id: sid,
                    allow_insecure: insecure,
                })))
            }
            OutboundConfig::Trojan {
                tag,
                server,
                port,
                password,
                tls,
                transport,
            } => {
                let (net, host, path, service_name) = match transport {
                    TransportConfig::Tcp => ("tcp".into(), String::new(), String::new(), String::new()),
                    TransportConfig::Ws { host, path } => {
                        ("ws".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::HttpUpgrade { host, path } => {
                        ("httpupgrade".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::Grpc { service_name } => {
                        ("grpc".into(), String::new(), String::new(), service_name.clone())
                    }
                };
                let (sec, sni, alpn, fp, pbk, sid, insecure) = match tls {
                    SecurityConfig::None => (
                        "none".into(),
                        String::new(),
                        vec![],
                        String::new(),
                        String::new(),
                        String::new(),
                        false,
                    ),
                    SecurityConfig::Tls {
                        sni,
                        alpn,
                        allow_insecure,
                    } => (
                        "tls".into(),
                        sni.clone(),
                        alpn.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                        *allow_insecure,
                    ),
                    SecurityConfig::Reality {
                        sni,
                        public_key,
                        short_id,
                        alpn,
                        fingerprint,
                    } => (
                        "reality".into(),
                        sni.clone(),
                        alpn.clone(),
                        fingerprint.clone(),
                        public_key.clone(),
                        short_id.clone(),
                        false,
                    ),
                };
                Ok(Some(Self::Trojan(TrojanConfig {
                    name: tag.clone(),
                    address: server.clone(),
                    port: *port,
                    password: password.clone(),
                    network: net,
                    host,
                    path,
                    service_name,
                    security: sec,
                    sni,
                    alpn,
                    fingerprint: fp,
                    public_key: pbk,
                    short_id: sid,
                    allow_insecure: insecure,
                })))
            }
            OutboundConfig::Shadowsocks {
                tag,
                server,
                port,
                method,
                password,
            } => Ok(Some(Self::Shadowsocks(ShadowsocksConfig {
                name: tag.clone(),
                address: server.clone(),
                port: *port,
                method: method.clone(),
                password: password.clone(),
            }))),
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
                keepalive,
            } => Ok(Some(Self::WireGuard(WireGuardConfig {
                name: tag.clone(),
                address: server.clone(),
                port: *port,
                private_key: private_key.clone(),
                peer_public_key: peer_public_key.clone(),
                pre_shared_key: pre_shared_key.clone(),
                reserved: *reserved,
                local_address: local_address.clone(),
                mtu: *mtu,
                keepalive: *keepalive,
            }))),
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
            } => Ok(Some(Self::Hysteria2(Hysteria2Config {
                name: tag.clone(),
                address: server.clone(),
                port: *port,
                password: password.clone(),
                sni: sni.clone(),
                alpn: alpn.clone(),
                allow_insecure: *allow_insecure,
                obfs_salamander: obfs_salamander.clone(),
                up_mbps: *up_mbps,
                down_mbps: *down_mbps,
            }))),
            OutboundConfig::Direct { .. } | OutboundConfig::Block { .. } => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vision_link() {
        let link = "vless://00000000-0000-4000-8000-000000000001@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234abcd&type=tcp#My%20VLESS%20Node";
        let p = ProxyLink::parse(link).unwrap();
        let ProxyLink::Vless(c) = p else { panic!("expected vless") };
        assert_eq!(c.address, "example.com");
        assert_eq!(c.port, 443);
        assert_eq!(c.flow, "xtls-rprx-vision");
        assert_eq!(c.security, "reality");
        assert_eq!(c.sni, "www.microsoft.com");
        assert_eq!(c.short_id, "1234abcd");
        assert_eq!(c.name, "My VLESS Node");
        assert!(matches!(c.to_security_config().unwrap(), SecurityConfig::Reality { .. }));
    }

    #[test]
    fn parses_vless_ws_tls_and_grpc_links() {
        let ws = "vless://00000000-0000-4000-8000-000000000001@cdn.example.com:443?security=tls&type=ws&host=ws.example.com&path=%2Fvless&alpn=http/1.1#WS";
        let ProxyLink::Vless(c) = ProxyLink::parse(ws).unwrap() else { panic!() };
        assert!(matches!(c.to_transport_config().unwrap(), TransportConfig::Ws { ref host, ref path } if host == "ws.example.com" && path == "/vless"));

        let grpc = "vless://00000000-0000-4000-8000-000000000001@g.example.com:443?security=tls&type=grpc&serviceName=mygun#gRPC";
        let ProxyLink::Vless(g) = ProxyLink::parse(grpc).unwrap() else { panic!() };
        assert!(matches!(g.to_transport_config().unwrap(), TransportConfig::Grpc { ref service_name } if service_name == "mygun"));
    }

    #[test]
    fn parses_trojan_tls_and_ws_links() {
        let link = "trojan://my%20pass@trojan.example.com:443?sni=cdn.example.com&alpn=h2,http/1.1&type=ws&host=cdn.example.com&path=%2Ftr#Trojan%20Node";
        let ProxyLink::Trojan(t) = ProxyLink::parse(link).unwrap() else {
            panic!("expected trojan");
        };
        assert_eq!(t.password, "my pass");
        assert_eq!(t.address, "trojan.example.com");
        assert_eq!(t.port, 443);
        assert_eq!(t.security, "tls");
        assert_eq!(t.sni, "cdn.example.com");
        assert_eq!(t.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(t.name, "Trojan Node");
        assert!(matches!(
            t.to_transport_config().unwrap(),
            TransportConfig::Ws { ref host, ref path } if host == "cdn.example.com" && path == "/tr"
        ));
    }

    #[test]
    fn parses_shadowsocks_sip002_legacy_and_ss2022_links() {
        // 1. SIP002 Base64 userinfo
        let ui = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret-pass");
        let sip002 = format!("ss://{ui}@ss.example.com:8388#SS%20AEAD");
        let ProxyLink::Shadowsocks(s1) = ProxyLink::parse(&sip002).unwrap() else {
            panic!("expected ss");
        };
        assert_eq!(s1.method, "aes-256-gcm");
        assert_eq!(s1.password, "secret-pass");
        assert_eq!(s1.address, "ss.example.com");
        assert_eq!(s1.port, 8388);
        assert_eq!(s1.name, "SS AEAD");

        // 2. Legacy all-Base64
        let leg = format!(
            "ss://{}#Legacy",
            STANDARD.encode("chacha20-ietf-poly1305:p@ss:word@198.51.100.10:9000")
        );
        let ProxyLink::Shadowsocks(s2) = ProxyLink::parse(&leg).unwrap() else {
            panic!("expected ss");
        };
        assert_eq!(s2.method, "chacha20-ietf-poly1305");
        assert_eq!(s2.password, "p@ss:word");
        assert_eq!(s2.address, "198.51.100.10");
        assert_eq!(s2.port, 9000);

        // 3. SS-2022 plain method:percent-encoded-psk (preserving literal `+` in Base64)
        let ss22 = "ss://2022-blake3-aes-128-gcm:abc+def%2F1234567890ABCQ%3D%3D@[2001:db8::1]:443#SS2022";
        let ProxyLink::Shadowsocks(s3) = ProxyLink::parse(ss22).unwrap() else {
            panic!("expected ss");
        };
        assert_eq!(s3.method, "2022-blake3-aes-128-gcm");
        assert_eq!(s3.password, "abc+def/1234567890ABCQ==");
        assert_eq!(s3.address, "2001:db8::1");
        assert_eq!(s3.port, 443);
        assert_eq!(s3.name, "SS2022");
    }

    #[test]
    fn parses_wireguard_link_with_warp_reserved() {
        let priv_b64 = STANDARD.encode([0x11u8; 32]);
        let pub_b64 = STANDARD.encode([0x22u8; 32]);
        let link = format!(
            "wireguard://{}@wg.example.com:2408?publickey={}&address=172.16.0.2/32,fd00::2/128&reserved=1,2,3&mtu=1280#WARP%20WG",
            priv_b64.replace('=', "%3D"),
            pub_b64.replace('=', "%3D"),
        );
        let ProxyLink::WireGuard(w) = ProxyLink::parse(&link).unwrap() else {
            panic!("expected wireguard");
        };
        assert_eq!(w.address, "wg.example.com");
        assert_eq!(w.port, 2408);
        assert_eq!(w.private_key, priv_b64);
        assert_eq!(w.peer_public_key, pub_b64);
        assert_eq!(w.reserved, [1, 2, 3]);
        assert_eq!(w.mtu, 1280);
        assert_eq!(w.local_address, vec!["172.16.0.2/32", "fd00::2/128"]);
        assert_eq!(w.name, "WARP WG");
    }

    #[test]
    fn parses_hysteria2_link_with_salamander_obfs() {
        let link = "hy2://my%20auth@hy2.example.com:8443/?sni=cdn.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret#Hy2%20Fast";
        let ProxyLink::Hysteria2(h) = ProxyLink::parse(link).unwrap() else {
            panic!("expected hysteria2");
        };
        assert_eq!(h.password, "my auth");
        assert_eq!(h.address, "hy2.example.com");
        assert_eq!(h.port, 8443);
        assert_eq!(h.sni, "cdn.example.com");
        assert!(h.allow_insecure);
        assert_eq!(h.obfs_salamander.as_deref(), Some("obfs-secret"));
        assert_eq!(h.name, "Hy2 Fast");
    }
}

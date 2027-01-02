//! Unified share-link parser for `vmess://` (v2rayN JSON), `vless://`,
//! `trojan://`, `ss://` (SIP002, legacy Base64, and Shadowsocks 2022),
//! `wg://` / `wireguard://`, `hy2://` / `hysteria2://`, and SlipNet DNS-tunnel
//! links (`dnstt://`, `noizdns://`, `slipstream://`, `dnst://`, `slipnet://`).

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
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
pub struct DnsttConfig {
    pub name: String,
    pub domain: String,
    pub pubkey: String,
    pub resolvers: Vec<String>,
    pub doh: Option<String>,
    pub dot: Option<String>,
    pub client_id_size: usize,
    pub noiz: bool,
    pub mtu: Option<usize>,
    pub backend: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl DnsttConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        let is_noiz_scheme = trimmed.starts_with("noizdns://");
        let normalized = if let Some(rest) = trimmed.strip_prefix("noizdns://") {
            format!("dnstt://{rest}")
        } else if trimmed.starts_with("dnstt://") {
            trimmed.to_string()
        } else {
            bail!("DNSTT link must start with dnstt:// or noizdns://");
        };

        let u = Url::parse(&normalized).context("invalid dnstt:// URI")?;
        let domain = u
            .host_str()
            .ok_or_else(|| anyhow!("dnstt:// link missing tunnel domain"))?
            .trim_matches(|c| c == '[' || c == ']' || c == '.')
            .to_string();
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let mut pubkey = get("pubkey");
        if pubkey.is_empty() {
            pubkey = get("publickey");
        }
        if pubkey.is_empty() {
            pubkey = get("pbk");
        }
        if pubkey.is_empty() && !u.username().is_empty() {
            pubkey = percent_decode_str(u.username());
        }
        if pubkey.is_empty() {
            bail!("dnstt:// link missing `pubkey` (64-char hex Noise public key)");
        }
        let _ = crate::outbound::dnstunnel::dnstt::parse_dnstt_pubkey(&pubkey)?;

        let mut resolvers: Vec<String> = Vec::new();
        for (k, v) in u.query_pairs() {
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "resolver" | "resolvers" | "dns" | "dns_server"
            ) {
                for item in v.split(',') {
                    let t = item.trim();
                    if !t.is_empty() {
                        resolvers.push(t.to_string());
                    }
                }
            }
        }
        if resolvers.is_empty() {
            resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
        }

        let doh = {
            let d = get("doh");
            if d.is_empty() {
                let d2 = get("doh_url");
                (!d2.is_empty()).then_some(d2)
            } else {
                Some(d)
            }
        };
        let dot = {
            let d = get("dot");
            if d.is_empty() {
                let d2 = get("dot_server");
                (!d2.is_empty()).then_some(d2)
            } else {
                Some(d)
            }
        };

        let noiz = is_noiz_scheme
            || matches!(get("noiz").as_str(), "1" | "true" | "yes")
            || matches!(get("noizdns").as_str(), "1" | "true" | "yes");
        let client_id_size = get("clientid-size")
            .parse::<usize>()
            .or_else(|_| get("client_id_size").parse::<usize>())
            .unwrap_or(8);
        let mtu = get("mtu").parse::<usize>().ok().filter(|&m| m >= 48);
        let backend = {
            let b = get("backend").to_ascii_lowercase();
            if b.is_empty() { "socks".into() } else { b }
        };
        let username = {
            let us = get("user");
            let us = if us.is_empty() { get("username") } else { us };
            (!us.is_empty()).then_some(us)
        };
        let password = {
            let pw = get("password");
            let pw = if pw.is_empty() { get("pass") } else { pw };
            (!pw.is_empty()).then_some(pw)
        };

        Ok(Self {
            name,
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
        })
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : {}", if self.noiz { "dnstt (NoizDNS stealth)" } else { "dnstt" });
        println!("  Domain     : {}", self.domain);
        println!("  PubKey     : {}", self.pubkey);
        println!("  Resolvers  : {}", self.resolvers.join(", "));
        if let Some(ref d) = self.doh {
            println!("  DoH        : {d}");
        }
        if let Some(ref d) = self.dot {
            println!("  DoT        : {d}");
        }
        println!("  Backend    : {}", self.backend);
        if self.client_id_size != 8 {
            println!("  ClientID   : {} bytes", self.client_id_size);
        }
        if let Some(m) = self.mtu {
            println!("  MTU        : {m}");
        }
    }
}

#[derive(Debug, Clone)]
pub struct SlipstreamConfig {
    pub name: String,
    pub domain: String,
    pub resolvers: Vec<String>,
    pub doh: Option<String>,
    pub dot: Option<String>,
    pub sni: String,
    pub allow_insecure: bool,
    pub backend: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl SlipstreamConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        if !trimmed.starts_with("slipstream://") {
            bail!("Slipstream link must start with slipstream://");
        }
        let u = Url::parse(trimmed).context("invalid slipstream:// URI")?;
        let domain = u
            .host_str()
            .ok_or_else(|| anyhow!("slipstream:// link missing tunnel domain"))?
            .trim_matches(|c| c == '[' || c == ']' || c == '.')
            .to_string();
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let mut resolvers: Vec<String> = Vec::new();
        for (k, v) in u.query_pairs() {
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "resolver" | "resolvers" | "dns" | "dns_server"
            ) {
                for item in v.split(',') {
                    let t = item.trim();
                    if !t.is_empty() {
                        resolvers.push(t.to_string());
                    }
                }
            }
        }
        if resolvers.is_empty() {
            resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
        }

        let doh = {
            let d = get("doh");
            (!d.is_empty()).then_some(d)
        };
        let dot = {
            let d = get("dot");
            (!d.is_empty()).then_some(d)
        };
        let sni = get("sni");
        // Slipstream servers normally use self-signed certificates unless strict verification is explicitly requested.
        let allow_insecure = !matches!(get("insecure").as_str(), "0" | "false" | "no")
            && !matches!(get("verify").as_str(), "1" | "true" | "yes");
        let backend = {
            let b = get("backend").to_ascii_lowercase();
            if b.is_empty() { "socks".into() } else { b }
        };
        let username = {
            let us = get("user");
            let us = if us.is_empty() { get("username") } else { us };
            let us = if us.is_empty() && !u.username().is_empty() {
                percent_decode_str(u.username())
            } else {
                us
            };
            (!us.is_empty()).then_some(us)
        };
        let password = {
            let pw = get("password");
            let pw = if pw.is_empty() { get("pass") } else { pw };
            let pw = if pw.is_empty() {
                u.password().map(percent_decode_str).unwrap_or_default()
            } else {
                pw
            };
            (!pw.is_empty()).then_some(pw)
        };

        Ok(Self {
            name,
            domain,
            resolvers,
            doh,
            dot,
            sni,
            allow_insecure,
            backend,
            username,
            password,
        })
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : slipstream (QUIC-over-DNS)");
        println!("  Domain     : {}", self.domain);
        println!("  Resolvers  : {}", self.resolvers.join(", "));
        if let Some(ref d) = self.doh {
            println!("  DoH        : {d}");
        }
        if let Some(ref d) = self.dot {
            println!("  DoT        : {d}");
        }
        println!("  SNI        : {}", dash(&self.sni));
        println!("  Backend    : {}", self.backend);
    }
}

/// Parse standard `dnst://<domain>/<transport>/<backend>?pubkey=...&resolver=...#name`
/// (`dnst-url-spec` used by `dnstm`, `SlipGate`, `NoizDNS`, `VayDNS`, and `Slipstream`).
fn parse_dnst_spec_link(link: &str) -> Result<ProxyLink> {
    let u = Url::parse(link.trim()).context("invalid dnst:// URI")?;
    let domain = u
        .host_str()
        .ok_or_else(|| anyhow!("dnst:// link missing tunnel domain"))?
        .trim_matches(|c| c == '[' || c == ']' || c == '.')
        .to_string();
    let name = u.fragment().map(percent_decode_str).unwrap_or_default();

    let segs: Vec<String> = u
        .path_segments()
        .map(|it| {
            it.filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let transport = segs.first().map(|s| s.as_str()).unwrap_or("dnstt");
    let backend = segs.get(1).map(|s| s.as_str()).unwrap_or("socks").to_string();

    let params: HashMap<String, String> = u
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let get = |k: &str| params.get(k).cloned().unwrap_or_default();

    let mut resolvers: Vec<String> = Vec::new();
    for (k, v) in u.query_pairs() {
        if matches!(k.to_ascii_lowercase().as_str(), "resolver" | "resolvers" | "dns") {
            for item in v.split(',') {
                let t = item.trim();
                if !t.is_empty() {
                    resolvers.push(t.to_string());
                }
            }
        }
    }
    if resolvers.is_empty() {
        resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
    }
    let doh = (!get("doh").is_empty()).then(|| get("doh"));
    let dot = (!get("dot").is_empty()).then(|| get("dot"));
    let username = {
        let s = get("user");
        let s = if s.is_empty() { get("username") } else { s };
        (!s.is_empty()).then_some(s)
    };
    let password = {
        let s = get("password");
        let s = if s.is_empty() { get("pass") } else { s };
        (!s.is_empty()).then_some(s)
    };

    match transport {
        "slipstream" | "quic" => Ok(ProxyLink::Slipstream(SlipstreamConfig {
            name,
            domain,
            resolvers,
            doh,
            dot,
            sni: get("sni"),
            allow_insecure: !matches!(get("insecure").as_str(), "0" | "false" | "no"),
            backend,
            username,
            password,
        })),
        "dnstt" | "noizdns" | "vaydns" | "" => {
            let pubkey = {
                let k = get("pubkey");
                if !k.is_empty() { k } else { get("publickey") }
            };
            if pubkey.is_empty() {
                bail!("dnst:// link for '{transport}' missing `pubkey` parameter");
            }
            let _ = crate::outbound::dnstunnel::dnstt::parse_dnstt_pubkey(&pubkey)?;
            let client_id_size = get("clientid-size")
                .parse::<usize>()
                .or_else(|_| get("client_id_size").parse::<usize>())
                .unwrap_or(8);
            let mtu = get("mtu").parse::<usize>().ok().filter(|&m| m >= 48);
            Ok(ProxyLink::Dnstt(DnsttConfig {
                name,
                domain,
                pubkey,
                resolvers,
                doh,
                dot,
                client_id_size,
                noiz: transport == "noizdns"
                    || matches!(get("noiz").as_str(), "1" | "true" | "yes"),
                mtu,
                backend,
                username,
                password,
            }))
        }
        other => bail!("unsupported dnst:// transport '{other}' (supported: dnstt, noizdns, vaydns, slipstream)"),
    }
}

#[derive(Debug, Clone)]
pub struct TorConfig {
    pub name: String,
    pub bridges: Vec<String>,
}

impl TorConfig {
    pub fn display_host(&self) -> String {
        for line in &self.bridges {
            if let Ok(Some(parsed)) = crate::outbound::tor::parse_tor_bridge_line(line, 1) {
                if let Some(wt) = parsed.webtunnel {
                    return wt.host;
                }
                return parsed.addr.ip().to_string();
            }
        }
        "tor".to_string()
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : tor (pure-Rust Arti)");
        println!("  Bridges    : {} configured", self.bridges.len());
        for (i, b) in self.bridges.iter().enumerate() {
            println!("    [{}] {}", i + 1, b);
        }
    }
}

pub fn is_slipnet_enc(s: &str) -> bool {
    strip_prefix_ascii_ci(s.trim(), "slipnet-enc://").is_some()
}

pub fn is_slipnet_bundle_enc(s: &str) -> bool {
    strip_prefix_ascii_ci(s.trim(), "slipnet-bundle-enc://").is_some()
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut dk = u;
    for _ in 1..iterations {
        let mut m = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac accepts any key");
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for i in 0..32 {
            dk[i] ^= u[i];
        }
    }
    dk
}

/// Decrypt a password-encrypted SlipNet bundle (`slipnet-bundle-enc://<base64>`)
/// using SlipNet's exact `BundleCrypto` wire format:
/// `[version=0x01][salt=16B][iv=12B][AES-256-GCM ciphertext+tag]`
/// with PBKDF2-HMAC-SHA256 (600,000 iterations).
pub fn decrypt_slipnet_bundle(link: &str, password: &str) -> Result<String> {
    if password.is_empty() {
        bail!("password is required to decrypt slipnet-bundle-enc:// bundle");
    }
    let b64 = strip_prefix_ascii_ci(link.trim(), "slipnet-bundle-enc://")
        .ok_or_else(|| anyhow!("expected slipnet-bundle-enc:// URI"))?
        .trim();
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let data = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .context("invalid Base64 inside slipnet-bundle-enc:// URI")?;

    if data.is_empty() || data[0] != 0x01 {
        bail!("unsupported slipnet-bundle-enc:// format version");
    }
    if data.len() < 1 + 16 + 12 + 16 {
        bail!("slipnet-bundle-enc:// bundle is truncated");
    }
    let salt = &data[1..17];
    let iv = &data[17..29];
    let ct = &data[29..];

    let key = pbkdf2_hmac_sha256_32(password.as_bytes(), salt, 600_000);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("invalid AES-256 key"))?;
    let plain = cipher
        .decrypt(iv.into(), ct)
        .map_err(|_| anyhow!("wrong password or corrupted slipnet-bundle-enc:// bundle"))?;
    String::from_utf8(plain).context("decrypted slipnet-bundle-enc:// payload is not valid UTF-8")
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.as_bytes()
        .get(..prefix.len())
        .map(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
        .unwrap_or(false)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Parse SlipNet's comma-separated `host:port:authoritative` resolver list (e.g.
/// `208.67.222.222:53:0,9.9.9.10:53:0`) into normalized resolver endpoints for
/// `udp`, `tcp`, `dot`, or `doh` DNS transport.
fn parse_slipnet_pipe_resolvers(raw: &str, dns_transport: &str) -> (Vec<String>, Option<String>) {
    let mut resolvers = Vec::new();
    let mut dot: Option<String> = None;

    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.starts_with("https://") || s.starts_with("tls://") || s.starts_with("tcp://") {
            if s.starts_with("tls://") && dot.is_none() {
                dot = Some(s.to_string());
            }
            resolvers.push(s.to_string());
            continue;
        }
        // Strip optional `:0` / `:1` authoritative flag
        let host_port = if let Some(rest) = s.strip_suffix(":0").or_else(|| s.strip_suffix(":1")) {
            if (rest.starts_with('[') && rest.contains("]:")) || rest.matches(':').count() == 1 {
                rest
            } else {
                s
            }
        } else {
            s
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            if let Some((h, tail)) = rest.split_once(']') {
                let p = tail
                    .strip_prefix(':')
                    .and_then(|ps| ps.parse::<u16>().ok())
                    .unwrap_or(53);
                (h.to_string(), p)
            } else {
                (host_port.to_string(), 53)
            }
        } else if host_port.matches(':').count() == 1 {
            let (h, ps) = host_port.split_once(':').unwrap();
            (h.to_string(), ps.parse::<u16>().unwrap_or(53))
        } else {
            (host_port.to_string(), 53)
        };
        if host.is_empty() {
            continue;
        }
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        match dns_transport {
            "tcp" => resolvers.push(format!("tcp://{host_fmt}:{port}")),
            "dot" => {
                let dot_port = if port == 53 { 853 } else { port };
                if dot.is_none() {
                    dot = Some(format!("tls://{host_fmt}:{dot_port}"));
                }
                resolvers.push(format!("{host_fmt}:{port}"));
            }
            _ => resolvers.push(format!("{host_fmt}:{port}")),
        }
    }

    (resolvers, dot)
}

/// Parse `slipnet://<base64-payload>[#name]` exported by `anonvector/SlipNet`
/// (supports SlipNet Android/CLI v1..v30+ pipe-delimited profiles, Base64 JSON
/// profile objects, and wrapped `dnst://`/`dnstt://`/`slipstream://`/`vless://` URIs).
fn parse_slipnet_link(link: &str) -> Result<ProxyLink> {
    let rest = strip_prefix_ascii_ci(link.trim(), "slipnet://")
        .ok_or_else(|| anyhow!("SlipNet link must start with slipnet://"))?;
    let (payload_raw, frag_name) = match rest.split_once('#') {
        Some((p, f)) => (p.trim(), Some(percent_decode_str(f))),
        None => (rest.trim(), None),
    };

    let decoded = decode_b64_utf8(payload_raw)
        .context("decoding Base64 payload inside slipnet:// URI")?;
    let trimmed = decoded.trim();

    // Case 1: Embedded URI inside slipnet://
    if ProxyLink::is_share_link(trimmed) && strip_prefix_ascii_ci(trimmed, "slipnet://").is_none() {
        return ProxyLink::parse(trimmed);
    }

    // Case 2: Pipe-delimited SlipNet Android/CLI export format (v1..v30+):
    // version|tunnelType|name|domain|resolvers|authMode|keepAlive|cc|port|host|gso|dnsttPublicKey|socksUser|socksPass|...
    let pipe_fields: Vec<&str> = trimmed.split('|').collect();
    if pipe_fields.len() >= 11 && pipe_fields[0].trim().parse::<u32>().is_ok() {
        let get_f = |idx: usize| pipe_fields.get(idx).map(|s| s.trim()).unwrap_or("");
        let tunnel_type = get_f(1).to_ascii_lowercase();
        let domain = get_f(3).trim_matches('.').to_string();
        let name = {
            let n = get_f(2);
            if !n.is_empty() {
                n.to_string()
            } else {
                frag_name
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| domain.clone())
            }
        };

        // v17+: hidden resolvers override position 4 when position 36 == "1"
        let resolvers_raw = if get_f(36) == "1" && !get_f(37).is_empty() {
            get_f(37)
        } else {
            get_f(4)
        };
        let dns_transport = {
            let tr = get_f(22).to_ascii_lowercase();
            if tr.is_empty() { "udp".to_string() } else { tr }
        };
        let (mut resolvers, dot) = parse_slipnet_pipe_resolvers(resolvers_raw, &dns_transport);
        if resolvers.is_empty() {
            resolvers = if dns_transport == "tcp" {
                vec!["tcp://8.8.8.8:53".into(), "tcp://1.1.1.1:53".into()]
            } else {
                vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()]
            };
        }
        let doh = if dns_transport == "doh" && !get_f(21).is_empty() {
            Some(get_f(21).to_string())
        } else {
            None
        };

        let pubkey = get_f(11).to_string();
        let username = (!get_f(12).is_empty()).then(|| get_f(12).to_string());
        let password = (!get_f(13).is_empty()).then(|| get_f(13).to_string());
        let noiz_stealth = get_f(38) == "1";
        let mtu = get_f(39).parse::<usize>().ok().filter(|&m| m >= 48);
        let vaydns_dnstt_compat = get_f(41) == "1";
        let vaydns_cid_size = get_f(49).parse::<usize>().unwrap_or(0);

        match tunnel_type.as_str() {
            // In SlipNet, `ss` is the short code for Slipstream (QUIC-over-DNS)
            "ss" | "slipstream" | "slipstream_ssh" => {
                if domain.is_empty() {
                    bail!("slipnet:// Slipstream profile missing tunnel domain");
                }
                return Ok(ProxyLink::Slipstream(SlipstreamConfig {
                    name,
                    domain,
                    resolvers,
                    doh,
                    dot,
                    sni: String::new(),
                    allow_insecure: true,
                    backend: "socks".into(),
                    username,
                    password,
                }));
            }
            "dnstt" | "dnstt_ssh" | "sayedns" | "sayedns_ssh" | "noizdns" | "noizdns_ssh"
            | "vaydns" | "vaydns_ssh" => {
                if domain.is_empty() {
                    bail!("slipnet:// {tunnel_type} profile missing tunnel domain");
                }
                if pubkey.is_empty() {
                    bail!("slipnet:// {tunnel_type} profile missing Curve25519 public key (field 11)");
                }
                let _ = crate::outbound::dnstunnel::dnstt::parse_dnstt_pubkey(&pubkey)?;
                let is_noiz = tunnel_type.starts_with("sayedns")
                    || tunnel_type.starts_with("noizdns")
                    || noiz_stealth;
                let is_vaydns = tunnel_type.starts_with("vaydns");
                let client_id_size = if is_vaydns {
                    if vaydns_dnstt_compat {
                        8
                    } else if vaydns_cid_size > 0 {
                        vaydns_cid_size
                    } else {
                        2
                    }
                } else {
                    8
                };
                return Ok(ProxyLink::Dnstt(DnsttConfig {
                    name,
                    domain,
                    pubkey,
                    resolvers,
                    doh,
                    dot,
                    client_id_size,
                    noiz: is_noiz,
                    mtu,
                    backend: "socks".into(),
                    username,
                    password,
                }));
            }
            "vless" => {
                let uuid_str = get_f(62);
                if uuid_str.is_empty() {
                    bail!("slipnet:// VLESS profile missing UUID (field 62)");
                }
                let uuid = Uuid::parse_str(uuid_str)
                    .context("invalid UUID inside slipnet:// VLESS profile")?;
                let security = {
                    let s = get_f(63).to_ascii_lowercase();
                    if s.is_empty() { "tls".into() } else { s }
                };
                let network = {
                    let n = get_f(64).to_ascii_lowercase();
                    if n.is_empty() { "ws".into() } else { n }
                };
                let path = {
                    let p = get_f(65);
                    if p.is_empty() { "/".into() } else { p.to_string() }
                };
                let address = {
                    let cdn = get_f(66);
                    if !cdn.is_empty() {
                        cdn.to_string()
                    } else if !domain.is_empty() {
                        domain.clone()
                    } else {
                        bail!("slipnet:// VLESS profile missing domain / CDN IP");
                    }
                };
                let port = get_f(67).parse::<u16>().unwrap_or(443);
                // v28 stores SNI in field 78; v25..v27 used field 71; fallback to domain (WS Host)
                let sni = {
                    let s78 = get_f(78);
                    let s71 = get_f(71);
                    if !s78.is_empty() {
                        s78.to_string()
                    } else if !s71.is_empty() {
                        s71.to_string()
                    } else {
                        domain.clone()
                    }
                };
                return Ok(ProxyLink::Vless(VlessConfig {
                    name,
                    address,
                    port,
                    uuid,
                    encryption: "none".into(),
                    flow: String::new(),
                    network,
                    host: domain,
                    path,
                    service_name: String::new(),
                    security,
                    sni,
                    alpn: Vec::new(),
                    fingerprint: String::new(),
                    public_key: String::new(),
                    short_id: String::new(),
                    allow_insecure: true,
                }));
            }
            "snowflake" | "tor" => {
                // v12+: field 26 holds Base64-encoded Tor bridge lines (e.g., webtunnel / direct)
                let bridges_b64 = get_f(26);
                let bridges: Vec<String> = if !bridges_b64.is_empty() {
                    let raw_lines = decode_b64_utf8(bridges_b64)
                        .context("decoding Base64 Tor bridge lines (field 26) inside slipnet://")?;
                    raw_lines
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .map(String::from)
                        .collect()
                } else {
                    Vec::new()
                };
                let display_name = if name.is_empty() {
                    "Tor".to_string()
                } else {
                    name
                };
                return Ok(ProxyLink::Tor(TorConfig {
                    name: display_name,
                    bridges,
                }));
            }
            other => {
                bail!(
                    "unsupported slipnet:// tunnel type '{other}' (supported: dnstt, ss/slipstream, vaydns, sayedns/noizdns, snowflake/tor, vless)"
                );
            }
        }
    }

    // Case 3: JSON profile object exported by SlipNet / SlipGate
    if trimmed.starts_with('{') {
        let v: serde_json::Value =
            serde_json::from_str(trimmed).context("parsing JSON inside slipnet:// URI")?;
        let obj = v
            .as_object()
            .ok_or_else(|| anyhow!("slipnet:// payload must be a JSON object"))?;

        let str_any = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(s) = obj.get(*k).and_then(|x| x.as_str()) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return t.to_string();
                    }
                }
            }
            String::new()
        };

        let proto = str_any(&["tunnelType", "tunnel_type", "tunnel", "type", "protocol", "mode"])
            .to_ascii_lowercase();
        let domain = str_any(&["domain", "tunnelDomain", "tunnel_domain", "server", "host"]);
        if domain.is_empty() {
            bail!("slipnet:// JSON profile missing `domain` / `tunnelDomain`");
        }
        let name = {
            let n = str_any(&["name", "remark", "tag", "title"]);
            if !n.is_empty() {
                n
            } else {
                frag_name.unwrap_or_default()
            }
        };

        let mut resolvers: Vec<String> = Vec::new();
        for key in ["resolvers", "dnsResolvers", "dns_resolvers", "resolver", "dnsServer", "dns_server"] {
            if let Some(val) = obj.get(key) {
                match val {
                    serde_json::Value::String(s) => {
                        for item in s.split(',') {
                            let t = item.trim();
                            if !t.is_empty() {
                                resolvers.push(t.to_string());
                            }
                        }
                    }
                    serde_json::Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let t = s.trim();
                                if !t.is_empty() {
                                    resolvers.push(t.to_string());
                                }
                            } else if let Some(robj) = item.as_object() {
                                if let Some(host) = robj.get("host").and_then(|x| x.as_str()) {
                                    let port = robj.get("port").and_then(|x| x.as_u64()).unwrap_or(53);
                                    resolvers.push(format!("{host}:{port}"));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if resolvers.is_empty() {
            resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
        }

        let doh = {
            let s = str_any(&["doh", "dohUrl", "doh_url"]);
            (!s.is_empty()).then_some(s)
        };
        let dot = {
            let s = str_any(&["dot", "dotServer", "dot_server"]);
            (!s.is_empty()).then_some(s)
        };
        let username = {
            let s = str_any(&["socksUsername", "socks_username", "username", "user"]);
            (!s.is_empty()).then_some(s)
        };
        let password = {
            let s = str_any(&["socksPassword", "socks_password", "password", "pass"]);
            (!s.is_empty()).then_some(s)
        };
        let backend = {
            let b = str_any(&["backend", "proxyType"]).to_ascii_lowercase();
            if b.is_empty() { "socks".into() } else { b }
        };

        if proto.contains("slipstream") || proto.contains("quic") {
            let sni = str_any(&["sni", "serverName", "server_name"]);
            let allow_insecure = obj
                .get("insecure")
                .or_else(|| obj.get("allowInsecure"))
                .and_then(|x| x.as_bool())
                .unwrap_or(true);
            return Ok(ProxyLink::Slipstream(SlipstreamConfig {
                name,
                domain,
                resolvers,
                doh,
                dot,
                sni,
                allow_insecure,
                backend,
                username,
                password,
            }));
        }

        // Default / DNSTT / NoizDNS / VayDNS
        let pubkey = str_any(&["pubkey", "publicKey", "public_key", "dnsttPublicKey", "dnstt_public_key"]);
        if pubkey.is_empty() {
            bail!("slipnet:// DNSTT profile missing `pubkey` / `dnsttPublicKey`");
        }
        let _ = crate::outbound::dnstunnel::dnstt::parse_dnstt_pubkey(&pubkey)?;
        let noiz = proto.contains("noiz")
            || obj
                .get("noiz")
                .or_else(|| obj.get("noizdns"))
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
        let client_id_size = obj
            .get("clientIdSize")
            .or_else(|| obj.get("client_id_size"))
            .and_then(|x| x.as_u64())
            .map(|v| v as usize)
            .unwrap_or(8);
        let mtu = obj
            .get("mtu")
            .and_then(|x| x.as_u64())
            .map(|v| v as usize)
            .filter(|&m| m >= 48);

        return Ok(ProxyLink::Dnstt(DnsttConfig {
            name,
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
        }));
    }

    bail!("unrecognized slipnet:// payload (expected SlipNet pipe-delimited profile, Base64 JSON profile, or embedded URI)")
}

#[derive(Debug, Clone)]
pub struct DncConfig {
    pub name: String,
    pub domains: Vec<String>,
    pub pubkey: String,
    pub resolvers: Vec<String>,
    pub direct: Option<String>,
    pub tcp_resolver: Option<String>,
    pub psk: Option<String>,
    pub carrier: String,
    pub stealth: bool,
    pub full_tag: bool,
    pub hunt: bool,
    pub scan: Vec<String>,
    pub pps: f64,
    pub cache: Option<String>,
}

impl DncConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let rest = strip_prefix_ascii_ci(link.trim(), "dnc://")
            .ok_or_else(|| anyhow!("DNC link must start with dnc://"))?;

        let (without_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let name = frag.map(percent_decode_str).unwrap_or_default();

        let (authority, query_opt) = match without_frag.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (without_frag, None),
        };
        let authority = authority.trim().trim_end_matches('/');

        let (userinfo_pk, host_part) = match authority.split_once('@') {
            Some((u, h)) => (percent_decode_str(u).trim().to_string(), h),
            None => (String::new(), authority),
        };

        let mut params: HashMap<String, String> = HashMap::new();
        if let Some(q) = query_opt {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                params.insert(k.to_ascii_lowercase(), v.into_owned());
            }
        }
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let get_bool = |keys: &[&str]| -> bool {
            keys.iter().any(|k| {
                matches!(
                    params.get(*k).map(|s| s.trim().to_ascii_lowercase()).as_deref(),
                    Some("1" | "true" | "yes" | "on")
                )
            })
        };

        let mut domains: Vec<String> = host_part
            .split(',')
            .map(|d| {
                let d = percent_decode_str(d);
                let d = d.trim().trim_end_matches('/');
                let d = d.strip_suffix(":53").unwrap_or(d);
                d.trim_matches('.').to_string()
            })
            .filter(|d| !d.is_empty())
            .collect();
        for extra in [get("domains"), get("domain")] {
            for d in extra.split(',') {
                let clean = d.trim().trim_matches('.').to_string();
                if !clean.is_empty() && !domains.contains(&clean) {
                    domains.push(clean);
                }
            }
        }
        if domains.is_empty() {
            bail!("dnc:// link missing delegated domain(s)");
        }

        let pubkey = if !userinfo_pk.is_empty() {
            userinfo_pk
        } else {
            let p1 = get("pubkey");
            if !p1.is_empty() {
                p1
            } else {
                let p2 = get("pk");
                if !p2.is_empty() { p2 } else { get("public_key") }
            }
        };
        let _ = crate::outbound::dnstunnel::dnc::crypto::parse_hex_key32(
            &pubkey,
            "DNC server public key",
        )?;

        let psk = {
            let p = get("psk").trim().to_string();
            if p.is_empty() {
                None
            } else {
                let _ = crate::outbound::dnstunnel::dnc::crypto::parse_hex_key32(&p, "DNC PSK")?;
                Some(p)
            }
        };

        let direct = {
            let d = get("direct").trim().to_string();
            (!d.is_empty()).then_some(d)
        };
        let tcp_resolver = {
            let t1 = get("tcp_resolver");
            let t2 = if !t1.is_empty() { t1 } else { get("tcp-resolver") };
            let t3 = if !t2.is_empty() { t2 } else { get("tcp") };
            let t = t3.trim().to_string();
            (!t.is_empty()).then_some(t)
        };

        let scan: Vec<String> = get("scan")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let hunt = get_bool(&["hunt"]) || !scan.is_empty();
        let pps: f64 = get("pps")
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 10.0)
            .unwrap_or(300.0);
        let cache = {
            let c = get("cache").trim().to_string();
            (!c.is_empty()).then_some(c)
        };

        let res_raw = {
            let r = get("resolvers");
            if !r.is_empty() { r } else { get("resolver") }
        };
        let mut resolvers: Vec<String> = res_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if resolvers.is_empty() && direct.is_none() && tcp_resolver.is_none() && !hunt {
            resolvers = vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()];
        }

        let carrier_raw = get("carrier");
        let carrier = crate::outbound::dnstunnel::dnc::dns::DncCarrier::parse(&carrier_raw)?
            .as_str()
            .to_string();
        let stealth = get_bool(&["stealth"]);
        let full_tag = get_bool(&["full_tag", "full-tag", "fulltag"]);

        let final_name = if name.is_empty() {
            domains[0].clone()
        } else {
            name
        };

        Ok(Self {
            name: final_name,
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
        })
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name        : {}", dash(&self.name));
        println!("  Protocol    : dnc (Elligator-2 X25519 + RLNC DNS Tunnel)");
        println!("  Domain(s)   : {}", self.domains.join(", "));
        println!("  PubKey      : {}", self.pubkey);
        if !self.resolvers.is_empty() {
            println!("  Resolvers   : {}", self.resolvers.join(", "));
        }
        if let Some(ref d) = self.direct {
            println!("  Direct UDP  : {d} (Base62)");
        }
        if let Some(ref t) = self.tcp_resolver {
            println!("  TCP/53 Res  : {t}");
        }
        println!("  Carrier     : {}", self.carrier);
        println!(
            "  Options     : stealth={} full_tag={} hunt={} pps={:.0} psk={}",
            self.stealth,
            self.full_tag,
            self.hunt,
            self.pps,
            if self.psk.is_some() { "configured" } else { "none" }
        );
        if !self.scan.is_empty() {
            println!("  Scan CIDRs  : {}", self.scan.join(", "));
        }
        if let Some(ref c) = self.cache {
            println!("  Cache File  : {c}");
        }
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
    Dnstt(DnsttConfig),
    Slipstream(SlipstreamConfig),
    Dnc(DncConfig),
    Tor(TorConfig),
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
        } else if trimmed.starts_with("dnstt://") || trimmed.starts_with("noizdns://") {
            Ok(Self::Dnstt(DnsttConfig::parse(trimmed)?))
        } else if trimmed.starts_with("slipstream://") {
            Ok(Self::Slipstream(SlipstreamConfig::parse(trimmed)?))
        } else if strip_prefix_ascii_ci(trimmed, "dnc://").is_some() {
            Ok(Self::Dnc(DncConfig::parse(trimmed)?))
        } else if trimmed.starts_with("dnst://") {
            parse_dnst_spec_link(trimmed)
        } else if strip_prefix_ascii_ci(trimmed, "slipnet://").is_some() {
            parse_slipnet_link(trimmed)
        } else if is_slipnet_enc(trimmed) {
            bail!(
                "slipnet-enc:// links are locked with SlipNet's private build-time key (not a user password) and cannot be decrypted outside official SlipNet builds; export an unlocked slipnet:// link or a password-protected slipnet-bundle-enc:// bundle instead"
            )
        } else if is_slipnet_bundle_enc(trimmed) {
            bail!(
                "slipnet-bundle-enc:// requires a password (pass --slipnet-password or paste into rcore-gui to enter the bundle password)"
            )
        } else {
            bail!("unsupported share link (expected vmess://, vless://, trojan://, ss://, wireguard://, hy2://, dnstt://, noizdns://, slipstream://, dnc://, dnst://, or slipnet://)")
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
            || t.starts_with("dnstt://")
            || t.starts_with("noizdns://")
            || t.starts_with("slipstream://")
            || strip_prefix_ascii_ci(t, "dnc://").is_some()
            || t.starts_with("dnst://")
            || strip_prefix_ascii_ci(t, "slipnet://").is_some()
            || is_slipnet_enc(t)
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Vmess(c) => &c.name,
            Self::Vless(c) => &c.name,
            Self::Trojan(c) => &c.name,
            Self::Shadowsocks(c) => &c.name,
            Self::WireGuard(c) => &c.name,
            Self::Hysteria2(c) => &c.name,
            Self::Dnstt(c) => &c.name,
            Self::Slipstream(c) => &c.name,
            Self::Dnc(c) => &c.name,
            Self::Tor(c) => &c.name,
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
            Self::Dnstt(c) => &c.domain,
            Self::Slipstream(c) => &c.domain,
            Self::Dnc(c) => c.domains.first().map(String::as_str).unwrap_or(""),
            Self::Tor(_) => "tor",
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
            Self::Dnstt(_) | Self::Slipstream(_) | Self::Dnc(_) => 53,
            Self::Tor(_) => 443,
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
            Self::Dnstt(c) => c.print_info(),
            Self::Slipstream(c) => c.print_info(),
            Self::Dnc(c) => c.print_info(),
            Self::Tor(c) => c.print_info(),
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
            Self::Dnstt(c) => Ok(OutboundConfig::Dnstt {
                tag: tag.into(),
                domain: c.domain.clone(),
                pubkey: c.pubkey.clone(),
                resolvers: c.resolvers.clone(),
                doh: c.doh.clone(),
                dot: c.dot.clone(),
                client_id_size: c.client_id_size,
                noiz: c.noiz,
                mtu: c.mtu,
                backend: c.backend.clone(),
                username: c.username.clone(),
                password: c.password.clone(),
            }),
            Self::Slipstream(c) => Ok(OutboundConfig::Slipstream {
                tag: tag.into(),
                domain: c.domain.clone(),
                resolvers: c.resolvers.clone(),
                doh: c.doh.clone(),
                dot: c.dot.clone(),
                sni: c.sni.clone(),
                allow_insecure: c.allow_insecure,
                backend: c.backend.clone(),
                username: c.username.clone(),
                password: c.password.clone(),
            }),
            Self::Dnc(c) => Ok(OutboundConfig::Dnc {
                tag: tag.into(),
                domains: c.domains.clone(),
                pubkey: c.pubkey.clone(),
                resolvers: c.resolvers.clone(),
                direct: c.direct.clone(),
                tcp_resolver: c.tcp_resolver.clone(),
                psk: c.psk.clone(),
                carrier: c.carrier.clone(),
                stealth: c.stealth,
                full_tag: c.full_tag,
                hunt: c.hunt,
                scan: c.scan.clone(),
                pps: c.pps,
                cache: c.cache.clone(),
            }),
            Self::Tor(c) => Ok(OutboundConfig::Tor {
                tag: tag.into(),
                bridges: c.bridges.clone(),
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
            } => Ok(Some(Self::Dnstt(DnsttConfig {
                name: tag.clone(),
                domain: domain.clone(),
                pubkey: pubkey.clone(),
                resolvers: resolvers.clone(),
                doh: doh.clone(),
                dot: dot.clone(),
                client_id_size: *client_id_size,
                noiz: *noiz,
                mtu: *mtu,
                backend: backend.clone(),
                username: username.clone(),
                password: password.clone(),
            }))),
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
            } => Ok(Some(Self::Slipstream(SlipstreamConfig {
                name: tag.clone(),
                domain: domain.clone(),
                resolvers: resolvers.clone(),
                doh: doh.clone(),
                dot: dot.clone(),
                sni: sni.clone(),
                allow_insecure: *allow_insecure,
                backend: backend.clone(),
                username: username.clone(),
                password: password.clone(),
            }))),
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
            } => Ok(Some(Self::Dnc(DncConfig {
                name: tag.clone(),
                domains: domains.clone(),
                pubkey: pubkey.clone(),
                resolvers: resolvers.clone(),
                direct: direct.clone(),
                tcp_resolver: tcp_resolver.clone(),
                psk: psk.clone(),
                carrier: carrier.clone(),
                stealth: *stealth,
                full_tag: *full_tag,
                hunt: *hunt,
                scan: scan.clone(),
                pps: *pps,
                cache: cache.clone(),
            }))),
            OutboundConfig::Tor { tag, bridges } => Ok(Some(Self::Tor(TorConfig {
                name: tag.clone(),
                bridges: bridges.clone(),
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

    #[test]
    fn parses_dnstt_slipstream_dnst_and_slipnet_links() {
        let pk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. dnstt://
        let l1 = format!("dnstt://t.example.com?pubkey={pk}&resolver=198.51.100.1:53,198.51.100.2:53&noiz=1#Outage%20DNSTT");
        let ProxyLink::Dnstt(d1) = ProxyLink::parse(&l1).unwrap() else {
            panic!("expected dnstt");
        };
        assert_eq!(d1.domain, "t.example.com");
        assert_eq!(d1.pubkey, pk);
        assert!(d1.noiz);
        assert_eq!(d1.resolvers, vec!["198.51.100.1:53", "198.51.100.2:53"]);
        assert_eq!(d1.name, "Outage DNSTT");

        // 2. dnst:// (standard dnst-url-spec)
        let l2 = format!("dnst://t.example.com/noizdns/socks?pubkey={pk}&resolver=8.8.8.8:53&clientid-size=12#NoizSpec");
        let ProxyLink::Dnstt(d2) = ProxyLink::parse(&l2).unwrap() else {
            panic!("expected dnstt from dnst://");
        };
        assert!(d2.noiz);
        assert_eq!(d2.client_id_size, 12);
        assert_eq!(d2.name, "NoizSpec");

        // 3. slipstream://
        let l3 = "slipstream://s.example.com?resolver=1.1.1.1:53&sni=s.example.com#Slip%20QUIC";
        let ProxyLink::Slipstream(s1) = ProxyLink::parse(l3).unwrap() else {
            panic!("expected slipstream");
        };
        assert_eq!(s1.domain, "s.example.com");
        assert_eq!(s1.resolvers, vec!["1.1.1.1:53"]);
        assert_eq!(s1.name, "Slip QUIC");

        // 4. slipnet:// Base64 JSON (SlipNet / SlipGate format)
        let json_payload = format!(
            r#"{{"name":"Iran Backup","tunnelType":"noizdns","tunnelDomain":"t.example.com","dnsttPublicKey":"{pk}","dnsResolvers":["198.51.100.10:53"]}}"#
        );
        let l4 = format!("slipnet://{}", URL_SAFE_NO_PAD.encode(json_payload));
        let ProxyLink::Dnstt(d3) = ProxyLink::parse(&l4).unwrap() else {
            panic!("expected dnstt from slipnet://");
        };
        assert_eq!(d3.name, "Iran Backup");
        assert!(d3.noiz);
        assert_eq!(d3.domain, "t.example.com");
        assert_eq!(d3.resolvers, vec!["198.51.100.10:53"]);

        // 5. slipnet:// v30 pipe-delimited DNSTT (TCP DNS + SOCKS5 auth)
        let pipe_dnstt = format!(
            "30|dnstt|@Node1|d.example.com|198.51.100.1:53:0,198.51.100.2:53:1|0|5000|bbr|1080|127.0.0.1|0|{pk}|alice@node|secret123|0|||22|0|127.0.0.1|0||tcp|password"
        );
        let l5 = format!("slipnet://{}", STANDARD.encode(pipe_dnstt));
        let ProxyLink::Dnstt(d4) = ProxyLink::parse(&l5).unwrap() else {
            panic!("expected dnstt from v30 pipe slipnet://");
        };
        assert_eq!(d4.name, "@Node1");
        assert_eq!(d4.domain, "d.example.com");
        assert_eq!(d4.pubkey, pk);
        assert_eq!(
            d4.resolvers,
            vec!["tcp://198.51.100.1:53", "tcp://198.51.100.2:53"]
        );
        assert_eq!(d4.username.as_deref(), Some("alice@node"));
        assert_eq!(d4.password.as_deref(), Some("secret123"));
        assert_eq!(d4.client_id_size, 8);

        // 6. slipnet:// v30 pipe-delimited `ss` (= Slipstream QUIC-over-DNS, UDP DNS)
        let pipe_ss = "30|ss|@Node1|s.example.com|198.51.100.3:53:0,198.51.100.4:53:0|0|5000|bbr|1080|127.0.0.1|0||bob@node|pass456|0|||22|0|127.0.0.1|0||udp|password";
        let l6 = format!("slipnet://{}", STANDARD.encode(pipe_ss));
        let ProxyLink::Slipstream(s2) = ProxyLink::parse(&l6).unwrap() else {
            panic!("expected slipstream from v30 pipe `ss` slipnet://");
        };
        assert_eq!(s2.name, "@Node1");
        assert_eq!(s2.domain, "s.example.com");
        assert_eq!(s2.resolvers, vec!["198.51.100.3:53", "198.51.100.4:53"]);
        assert_eq!(s2.username.as_deref(), Some("bob@node"));
        assert_eq!(s2.password.as_deref(), Some("pass456"));
        assert!(s2.allow_insecure);

        // 7. slipnet:// v30 pipe-delimited VayDNS (dnsttCompat=1 -> 8-byte ClientID, TCP DNS)
        let mut vay_fields = vec![""; 50];
        vay_fields[0] = "30";
        vay_fields[1] = "vaydns";
        vay_fields[2] = "@VayNode";
        vay_fields[3] = "v.example.com";
        vay_fields[4] = "198.51.100.5:53:0";
        vay_fields[11] = pk;
        vay_fields[12] = "carol";
        vay_fields[13] = "pw";
        vay_fields[22] = "tcp";
        vay_fields[41] = "1"; // vaydnsDnsttCompat = true
        let l7 = format!("slipnet://{}", STANDARD.encode(vay_fields.join("|")));
        let ProxyLink::Dnstt(d5) = ProxyLink::parse(&l7).unwrap() else {
            panic!("expected dnstt/vaydns from v30 pipe slipnet://");
        };
        assert_eq!(d5.name, "@VayNode");
        assert_eq!(d5.domain, "v.example.com");
        assert_eq!(d5.client_id_size, 8);
        assert_eq!(d5.resolvers, vec!["tcp://198.51.100.5:53"]);

        // Native VayDNS (dnsttCompat=0 -> default 2-byte ClientID)
        vay_fields[41] = "0";
        let l8 = format!("slipnet://{}", STANDARD.encode(vay_fields.join("|")));
        let ProxyLink::Dnstt(d6) = ProxyLink::parse(&l8).unwrap() else {
            panic!("expected native vaydns from v30 pipe slipnet://");
        };
        assert_eq!(d6.client_id_size, 2);

        // 8. slipnet:// v28 snowflake (Tor with Base64 WebTunnel bridges in field 26)
        let wt_lines = "webtunnel [2001:db8:1::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example.com/path ver=0.0.5\nwebtunnel [2001:db8:1::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://bridge2.example.com/path2 ver=0.0.5";
        let mut sf_fields = vec![String::new(); 30];
        sf_fields[0] = "28".into();
        sf_fields[1] = "snowflake".into();
        sf_fields[2] = "@TorNode".into();
        sf_fields[26] = STANDARD.encode(wt_lines);
        let l9 = format!("slipnet://{}", STANDARD.encode(sf_fields.join("|")));
        let ProxyLink::Tor(tor_cfg) = ProxyLink::parse(&l9).unwrap() else {
            panic!("expected Tor from slipnet:// snowflake link");
        };
        assert_eq!(tor_cfg.name, "@TorNode");
        assert_eq!(tor_cfg.bridges.len(), 2);
        assert_eq!(tor_cfg.display_host(), "bridge.example.com");

        // 9. slipnet-bundle-enc:// PBKDF2-HMAC-SHA256 + AES-256-GCM roundtrip
        let salt = [0x11u8; 16];
        let iv = [0x22u8; 12];
        let key = pbkdf2_hmac_sha256_32(b"test-pass", &salt, 600_000);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher.encrypt((&iv).into(), l9.as_bytes()).unwrap();
        let mut blob = Vec::with_capacity(1 + 16 + 12 + ct.len());
        blob.push(0x01);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ct);
        let bundle_uri = format!("slipnet-bundle-enc://{}", STANDARD.encode(&blob));
        let decrypted = decrypt_slipnet_bundle(&bundle_uri, "test-pass").unwrap();
        assert_eq!(decrypted, l9);
        assert!(decrypt_slipnet_bundle(&bundle_uri, "wrong-pass").is_err());

        // 10. dnc:// share link parsing (multi-domain, swarm resolvers, direct, tcp_resolver, psk, stealth, full_tag)
        let psk = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let dnc_link = format!(
            "dnc://{pk}@t1.example.com,t2.example.com?resolver=8.8.8.8:53,1.1.1.1:53&direct=198.51.100.10:53&tcp_resolver=1.1.1.1:53&carrier=txt-ascii&psk={psk}&stealth=1&full_tag=1&hunt=1&scan=198.51.100.0/24&pps=450&cache=/tmp/res.txt#My%20DNC"
        );
        assert!(ProxyLink::is_share_link(&dnc_link));
        let ProxyLink::Dnc(dnc) = ProxyLink::parse(&dnc_link).unwrap() else {
            panic!("expected dnc");
        };
        assert_eq!(dnc.name, "My DNC");
        assert_eq!(dnc.domains, vec!["t1.example.com", "t2.example.com"]);
        assert_eq!(dnc.pubkey, pk);
        assert_eq!(dnc.resolvers, vec!["8.8.8.8:53", "1.1.1.1:53"]);
        assert_eq!(dnc.direct.as_deref(), Some("198.51.100.10:53"));
        assert_eq!(dnc.tcp_resolver.as_deref(), Some("1.1.1.1:53"));
        assert_eq!(dnc.carrier, "txt-ascii");
        assert_eq!(dnc.psk.as_deref(), Some(psk));
        assert!(dnc.stealth);
        assert!(dnc.full_tag);
        assert!(dnc.hunt);
        assert_eq!(dnc.scan, vec!["198.51.100.0/24"]);
        assert_eq!(dnc.pps, 450.0);
        assert_eq!(dnc.cache.as_deref(), Some("/tmp/res.txt"));
    }
}

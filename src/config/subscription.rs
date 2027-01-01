//! 100% pure-Rust subscription URL fetcher & parser.
//!
//! Supports `http://` and `https://` subscription URLs returning either:
//! - Base64-encoded or plain-text `vless://` / `vmess://` / `trojan://` / `ss://` / `wg://` / `hy2://` share-link lists (typical `xray` header)
//! - Full `sing-box` JSON configurations (typical `sing-box` header)
//!
//! Sends the `xray` `User-Agent` header by default, with optional `--sub-header`
//! presets (`xray`, `sing-box`), custom `User-Agent` strings, or arbitrary
//! `Name: Value` HTTP headers.

use std::io::Read;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::common::BoxStream;
use crate::config::{parse_json_config, CoreConfig, OutboundConfig, ProxyLink};
use crate::transport::tls::wrap_tls;
use crate::{log_debug, log_info, log_warn};

/// Default `User-Agent` sent when `--sub-header` is omitted or set to `xray`.
pub const DEFAULT_XRAY_UA: &str = "Xray/25.1.30";

/// `User-Agent` sent when `--sub-header` is set to `sing-box` (or `singbox`).
pub const DEFAULT_SINGBOX_UA: &str = "sing-box/1.12.0";

const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

const OTHER_PROXY_SCHEMES: &[&str] = &[
    "ssr://",
    "hysteria://",
    "tuic://",
    "socks://",
    "http://",
    "https://",
];

/// Returns `true` if `s` looks like an HTTP(S) subscription URL.
pub fn is_subscription_url(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("https://") || t.starts_with("http://")
}

/// Options controlling how a subscription URL is fetched and which node is selected.
#[derive(Debug, Clone)]
pub struct SubscriptionOptions {
    /// Raw `-H` / `--sub-header` arguments (`xray`, `sing-box`, custom UA, or `Name: Value`).
    pub headers: Vec<String>,
    /// Optional 1-based index or case-insensitive name/tag substring.
    pub node: Option<String>,
    /// Connect/read timeout for the HTTP(S) request.
    pub timeout: Duration,
}

impl Default for SubscriptionOptions {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            node: None,
            timeout: Duration::from_secs(15),
        }
    }
}

fn resolve_ua_preset(val: &str) -> String {
    match val.trim().to_ascii_lowercase().as_str() {
        "xray" => DEFAULT_XRAY_UA.to_string(),
        "sing-box" | "singbox" => DEFAULT_SINGBOX_UA.to_string(),
        _ => val.trim().to_string(),
    }
}

impl SubscriptionOptions {
    /// Resolve `(user_agent, extra_headers)` from the user's `--sub-header` values.
    ///
    /// Rules:
    /// - Default (no header given): `User-Agent: Xray/25.1.30`
    /// - Value without `:` -> `User-Agent` preset (`xray`, `sing-box`/`singbox`) or literal UA
    /// - Value with `:` -> `Name: Value` HTTP header (`User-Agent: ...` overrides the default UA)
    pub fn resolve_headers(&self) -> Result<(String, Vec<(String, String)>)> {
        let mut user_agent = DEFAULT_XRAY_UA.to_string();
        let mut extra: Vec<(String, String)> = Vec::new();

        for raw in &self.headers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('\r') || trimmed.contains('\n') {
                bail!("invalid subscription header '{trimmed}': must not contain CR/LF");
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.is_empty() {
                    bail!("invalid subscription header '{trimmed}': empty header name");
                }
                if name.eq_ignore_ascii_case("user-agent") {
                    if !value.is_empty() {
                        user_agent = resolve_ua_preset(value);
                    }
                } else if name.eq_ignore_ascii_case("connection") {
                    // Connection: close is managed by the HTTP/1.1 client.
                } else {
                    extra.push((name.to_string(), value.to_string()));
                }
            } else {
                user_agent = resolve_ua_preset(trimmed);
            }
        }

        Ok((user_agent, extra))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

impl SubscriptionUserInfo {
    pub fn parse(header_val: &str) -> Option<Self> {
        let mut info = Self::default();
        let mut any = false;
        for part in header_val.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let Ok(num) = v.trim().parse::<u64>() else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => {
                    info.upload = Some(num);
                    any = true;
                }
                "download" => {
                    info.download = Some(num);
                    any = true;
                }
                "total" => {
                    info.total = Some(num);
                    any = true;
                }
                "expire" => {
                    info.expire = Some(num);
                    any = true;
                }
                _ => {}
            }
        }
        any.then_some(info)
    }
}

#[derive(Debug, Clone)]
pub enum SubscriptionPayload {
    SingBox(CoreConfig),
    Links(Vec<ProxyLink>),
}

#[derive(Debug, Clone)]
pub struct SubscriptionResult {
    pub url: String,
    pub user_agent: String,
    pub title: Option<String>,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub payload: SubscriptionPayload,
    pub skipped_links: usize,
}

fn format_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let v = b as f64;
    if v >= TIB {
        format!("{:.2} TiB", v / TIB)
    } else if v >= GIB {
        format!("{:.2} GiB", v / GIB)
    } else if v >= MIB {
        format!("{:.2} MiB", v / MIB)
    } else if v >= KIB {
        format!("{:.1} KiB", v / KIB)
    } else {
        format!("{b} B")
    }
}

fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    // Howard Hinnant civil_from_days algorithm (UTC, pure integer math).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

fn link_summary_parts(link: &ProxyLink) -> (&'static str, String, String, u16, String, String) {
    match link {
        ProxyLink::Vless(c) => (
            "vless",
            c.name.clone(),
            c.address.clone(),
            c.port,
            c.security.clone(),
            c.network.clone(),
        ),
        ProxyLink::Vmess(c) => (
            "vmess",
            c.name.clone(),
            c.address.clone(),
            c.port,
            if c.tls.is_empty() {
                "none".into()
            } else {
                c.tls.clone()
            },
            if c.network.is_empty() {
                "tcp".into()
            } else {
                c.network.clone()
            },
        ),
        ProxyLink::Trojan(c) => (
            "trojan",
            c.name.clone(),
            c.address.clone(),
            c.port,
            c.security.clone(),
            c.network.clone(),
        ),
        ProxyLink::Shadowsocks(c) => (
            "ss",
            c.name.clone(),
            c.address.clone(),
            c.port,
            c.method.clone(),
            "tcp+udp".into(),
        ),
        ProxyLink::WireGuard(c) => (
            "wg",
            c.name.clone(),
            c.address.clone(),
            c.port,
            "noise".into(),
            "udp".into(),
        ),
        ProxyLink::Hysteria2(c) => (
            "hy2",
            c.name.clone(),
            c.address.clone(),
            c.port,
            if c.obfs_salamander.is_some() {
                "salamander".into()
            } else {
                "tls".into()
            },
            "quic".into(),
        ),
        ProxyLink::Dnstt(c) => (
            if c.noiz { "noiz" } else { "dnstt" },
            c.name.clone(),
            c.domain.clone(),
            53,
            "noise-nk".into(),
            if c.doh.is_some() {
                "doh".into()
            } else if c.dot.is_some() {
                "dot".into()
            } else {
                "dns-txt".into()
            },
        ),
        ProxyLink::Slipstream(c) => (
            "slip",
            c.name.clone(),
            c.domain.clone(),
            53,
            "quic-tls".into(),
            if c.doh.is_some() {
                "doh".into()
            } else if c.dot.is_some() {
                "dot".into()
            } else {
                "dns-txt".into()
            },
        ),
        ProxyLink::Dnc(c) => (
            "dnc",
            c.name.clone(),
            c.domains.first().cloned().unwrap_or_default(),
            53,
            if c.full_tag {
                "elligator-16b".into()
            } else {
                "elligator-8b".into()
            },
            if c.direct.is_some() {
                format!("direct/{}", c.carrier)
            } else if c.tcp_resolver.is_some() {
                format!("tcp53/{}", c.carrier)
            } else {
                format!("dns/{}", c.carrier)
            },
        ),
        ProxyLink::Tor(c) => (
            "tor",
            c.name.clone(),
            c.display_host(),
            443,
            "tor-arti".into(),
            if c.bridges.is_empty() {
                "direct".into()
            } else {
                format!("{} bridge(s)", c.bridges.len())
            },
        ),
    }
}

impl SubscriptionResult {
    /// Extract all supported proxy nodes from this subscription as `ProxyLink`s.
    pub fn all_links(&self) -> Result<Vec<ProxyLink>> {
        match &self.payload {
            SubscriptionPayload::Links(links) => Ok(links.clone()),
            SubscriptionPayload::SingBox(cfg) => {
                let mut out = Vec::new();
                for ob in &cfg.outbounds {
                    if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                        out.push(link);
                    }
                }
                Ok(out)
            }
        }
    }

    /// Select a single `ProxyLink` honoring `node_filter` (1-based index or name/tag substring).
    pub fn select_link(&self, node_filter: Option<&str>) -> Result<ProxyLink> {
        let links = self.all_links()?;
        if links.is_empty() {
            bail!("subscription '{}' contains no supported vless/vmess nodes", self.url);
        }
        let Some(sel) = node_filter.map(str::trim).filter(|s| !s.is_empty()) else {
            // For sing-box JSON, prefer `route.final_outbound` if it's a proxy node.
            if let SubscriptionPayload::SingBox(cfg) = &self.payload {
                if let Some(found) = links.iter().find(|l| l.name() == cfg.route.final_outbound) {
                    return Ok(found.clone());
                }
            }
            return Ok(links[0].clone());
        };
        if let Ok(idx) = sel.parse::<usize>() {
            if idx >= 1 && idx <= links.len() {
                return Ok(links[idx - 1].clone());
            }
            bail!(
                "subscription node index {idx} out of range (available: 1..={}; run `rcore sub -c <url>` to list nodes)",
                links.len()
            );
        }
        let needle = sel.to_ascii_lowercase();
        if let Some(found) = links.iter().find(|l| {
            l.name().to_ascii_lowercase().contains(&needle)
                || l.address().to_ascii_lowercase().contains(&needle)
        }) {
            return Ok(found.clone());
        }
        bail!(
            "no subscription node matching '{sel}' across {} node(s) (run `rcore sub -c <url>` to list nodes)",
            links.len()
        )
    }

    /// Apply `node_filter` to a `CoreConfig` returned by a `sing-box` subscription.
    pub fn into_core_config(
        self,
        node_filter: Option<&str>,
        socks: Option<std::net::SocketAddr>,
        http: Option<std::net::SocketAddr>,
        mixed: Option<std::net::SocketAddr>,
        tun: bool,
        tun_name: String,
        auto_route: bool,
    ) -> Result<(CoreConfig, bool)> {
        match self.payload {
            SubscriptionPayload::SingBox(mut cfg) => {
                if let Some(sel) = node_filter.map(str::trim).filter(|s| !s.is_empty()) {
                    let proxy_tags: Vec<String> = cfg
                        .outbounds
                        .iter()
                        .filter_map(|o| match o {
                            OutboundConfig::Vless { tag, .. }
                            | OutboundConfig::Vmess { tag, .. }
                            | OutboundConfig::Trojan { tag, .. }
                            | OutboundConfig::Shadowsocks { tag, .. }
                            | OutboundConfig::WireGuard { tag, .. }
                            | OutboundConfig::Hysteria2 { tag, .. }
                            | OutboundConfig::Dnstt { tag, .. }
                            | OutboundConfig::Slipstream { tag, .. }
                            | OutboundConfig::Dnc { tag, .. }
                            | OutboundConfig::Tor { tag, .. } => Some(tag.clone()),
                            _ => None,
                        })
                        .collect();
                    if proxy_tags.is_empty() {
                        bail!("sing-box subscription contains no supported proxy outbounds (vless/vmess/trojan/shadowsocks/wireguard/hysteria2)");
                    }
                    let chosen = if let Ok(idx) = sel.parse::<usize>() {
                        if idx >= 1 && idx <= proxy_tags.len() {
                            proxy_tags[idx - 1].clone()
                        } else {
                            bail!(
                                "subscription node index {idx} out of range (available: 1..={})",
                                proxy_tags.len()
                            );
                        }
                    } else {
                        let needle = sel.to_ascii_lowercase();
                        proxy_tags
                            .iter()
                            .find(|t| t.to_ascii_lowercase().contains(&needle))
                            .cloned()
                            .ok_or_else(|| {
                                anyhow!(
                                    "no sing-box outbound matching '{sel}' (run `rcore sub -c <url>` to list nodes)"
                                )
                            })?
                    };
                    cfg.route.final_outbound = chosen;
                }
                // `true` = caller should apply CLI inbound overrides (just like a JSON config).
                Ok((cfg, true))
            }
            SubscriptionPayload::Links(_) => {
                let link = self.select_link(node_filter)?;
                let mut s = socks;
                let mut h = http;
                if s.is_none() && h.is_none() && mixed.is_none() && !tun {
                    s = Some("127.0.0.1:1080".parse().unwrap());
                    h = Some("127.0.0.1:8080".parse().unwrap());
                }
                let cfg =
                    CoreConfig::from_proxy_link(&link, s, h, mixed, tun, tun_name, auto_route)?;
                Ok((cfg, false))
            }
        }
    }

    pub fn print_summary(&self) -> Result<()> {
        let format_str = match &self.payload {
            SubscriptionPayload::SingBox(_) => "sing-box JSON",
            SubscriptionPayload::Links(_) => "share-link list",
        };
        println!("== Subscription ==");
        println!("  URL        : {}", self.url);
        println!("  User-Agent : {}", self.user_agent);
        if let Some(ref title) = self.title {
            println!("  Title      : {title}");
        }
        if let Some(ref ui) = self.userinfo {
            let used = ui.upload.unwrap_or(0).saturating_add(ui.download.unwrap_or(0));
            match ui.total {
                Some(total) if total > 0 => {
                    println!(
                        "  Traffic    : {} / {} (up: {}, down: {})",
                        format_bytes(used),
                        format_bytes(total),
                        format_bytes(ui.upload.unwrap_or(0)),
                        format_bytes(ui.download.unwrap_or(0)),
                    );
                }
                _ => {
                    println!(
                        "  Traffic    : up {}, down {}",
                        format_bytes(ui.upload.unwrap_or(0)),
                        format_bytes(ui.download.unwrap_or(0)),
                    );
                }
            }
            if let Some(exp) = ui.expire {
                if exp > 0 {
                    println!("  Expire     : {}", format_unix_utc(exp));
                }
            }
        }
        println!("  Format     : {format_str}");

        let links = self.all_links()?;
        println!("  Nodes ({}):", links.len());
        for (idx, link) in links.iter().enumerate() {
            let (proto, name, addr, port, sec, net) = link_summary_parts(link);
            let display_name = if name.is_empty() { "-" } else { name.as_str() };
            println!(
                "    [{:>2}] {:<5}  {:<28}  {addr}:{port}  ({sec}/{net})",
                idx + 1,
                proto,
                display_name
            );
        }
        if self.skipped_links > 0 {
            println!(
                "  Note       : skipped {} unsupported protocol link(s)",
                self.skipped_links
            );
        }
        Ok(())
    }
}

fn decode_base64_flexible(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()
}

fn decode_profile_title(raw: &str) -> String {
    let t = raw.trim();
    if let Some(b64) = t
        .strip_prefix("base64:")
        .or_else(|| t.strip_prefix("BASE64:"))
    {
        if let Some(bytes) = decode_base64_flexible(b64) {
            if let Ok(s) = String::from_utf8(bytes) {
                let s = s.trim();
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    t.to_string()
}

fn extract_links(text: &str) -> (Vec<ProxyLink>, usize) {
    let mut links = Vec::new();
    let mut skipped = 0usize;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if ProxyLink::is_share_link(l) {
            match ProxyLink::parse(l) {
                Ok(parsed) => links.push(parsed),
                Err(e) => {
                    log_warn!("config/sub", "skipping malformed share link: {e:#}");
                    skipped += 1;
                }
            }
        } else {
            let lower = l.to_ascii_lowercase();
            if OTHER_PROXY_SCHEMES.iter().any(|s| lower.starts_with(s)) {
                skipped += 1;
            }
        }
    }
    (links, skipped)
}

/// Parse a raw subscription response body (sing-box JSON, plain share links, or base64 share links).
pub fn parse_subscription_body(body: &str) -> Result<(SubscriptionPayload, usize)> {
    let trimmed = body.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("subscription returned an empty response body");
    }

    // 1. Direct sing-box JSON
    if trimmed.starts_with('{') {
        let cfg = parse_json_config(trimmed)
            .context("parsing sing-box JSON returned by subscription")?;
        return Ok((SubscriptionPayload::SingBox(cfg), 0));
    }

    // 2. Plain-text share links
    let (plain_links, plain_skipped) = extract_links(trimmed);
    if !plain_links.is_empty() {
        return Ok((SubscriptionPayload::Links(plain_links), plain_skipped));
    }

    // 3. Base64-encoded body (share links or sing-box JSON)
    if let Some(decoded_bytes) = decode_base64_flexible(trimmed) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            let d = decoded_str.trim_start_matches('\u{feff}').trim();
            if d.starts_with('{') {
                let cfg = parse_json_config(d)
                    .context("parsing base64-encoded sing-box JSON returned by subscription")?;
                return Ok((SubscriptionPayload::SingBox(cfg), 0));
            }
            let (b64_links, b64_skipped) = extract_links(d);
            if !b64_links.is_empty() {
                return Ok((SubscriptionPayload::Links(b64_links), b64_skipped));
            }
            if b64_skipped > 0 {
                bail!(
                    "subscription decoded {b64_skipped} link(s), but none are supported vless://, vmess://, trojan://, or ss:// links (or sing-box JSON)"
                );
            }
        }
    }

    if plain_skipped > 0 {
        bail!(
            "subscription returned {plain_skipped} link(s), but none are supported vless://, vmess://, trojan://, or ss:// links (or sing-box JSON)"
        );
    }

    bail!(
        "subscription body is neither valid sing-box JSON nor a plain/base64 share-link list (hint: try --sub-header xray or --sub-header sing-box)"
    )
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if sz == 0 || data.len() < sz {
            break;
        }
        out.extend_from_slice(&data[..sz]);
        data = if data.len() >= sz + 2 {
            &data[sz + 2..]
        } else {
            &[]
        };
    }
    out
}

fn decompress_body(encoding: Option<&str>, data: Vec<u8>) -> Result<Vec<u8>> {
    let Some(enc) = encoding else {
        return Ok(data);
    };
    let enc = enc.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" {
        return Ok(data);
    }
    if enc.contains("gzip") {
        let mut dec = GzDecoder::new(&data[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .context("decompressing gzip subscription response")?;
        return Ok(out);
    }
    if enc.contains("deflate") {
        let mut out = Vec::new();
        if ZlibDecoder::new(&data[..]).read_to_end(&mut out).is_ok() {
            return Ok(out);
        }
        out.clear();
        DeflateDecoder::new(&data[..])
            .read_to_end(&mut out)
            .context("decompressing deflate subscription response")?;
        return Ok(out);
    }
    bail!("unsupported subscription Content-Encoding '{enc}'")
}

async fn read_response_capped(stream: &mut BoxStream, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            bail!("subscription response exceeded maximum allowed size ({max_bytes} bytes)");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Fetch and parse a remote HTTP(S) subscription URL in 100% pure Rust.
pub async fn fetch_subscription(
    url_str: &str,
    opts: &SubscriptionOptions,
) -> Result<SubscriptionResult> {
    let (user_agent, extra_headers) = opts.resolve_headers()?;
    let timeout = if opts.timeout.is_zero() {
        Duration::from_secs(15)
    } else {
        opts.timeout
    };

    let mut current = url_str.trim().to_string();
    for redirect in 0..=MAX_REDIRECTS {
        let u = Url::parse(&current)
            .with_context(|| format!("invalid subscription URL '{current}'"))?;
        let tls = match u.scheme() {
            "https" => true,
            "http" => false,
            other => bail!("unsupported subscription URL scheme '{other}' (expected http or https)"),
        };
        let host = u
            .host_str()
            .ok_or_else(|| anyhow!("subscription URL '{current}' missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let default_port = if tls { 443 } else { 80 };
        let port = u.port_or_known_default().unwrap_or(default_port);
        let host_header = if port == default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let mut path = u.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }

        log_debug!(
            "config/sub",
            "fetching subscription ({}) via {}:{} User-Agent='{}' (redirect={redirect})",
            u.scheme(),
            host,
            port,
            user_agent
        );

        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .with_context(|| format!("timeout connecting to subscription host {host}:{port}"))?
            .with_context(|| format!("connecting to subscription host {host}:{port}"))?;
        let _ = tcp.set_nodelay(true);

        let mut stream: BoxStream = Box::new(tcp);
        if tls {
            let alpn = vec!["http/1.1".to_string()];
            stream = tokio::time::timeout(timeout, wrap_tls(stream, &host, &alpn, false))
                .await
                .with_context(|| format!("TLS handshake timeout with subscription host {host}"))?
                .with_context(|| format!("TLS handshake failed with subscription host {host}"))?;
        }

        let has_custom = |name: &str| {
            extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name))
        };
        let mut req = format!("GET {path} HTTP/1.1\r\n");
        if !has_custom("host") {
            req.push_str(&format!("Host: {host_header}\r\n"));
        }
        req.push_str(&format!("User-Agent: {user_agent}\r\n"));
        if !has_custom("accept") {
            req.push_str("Accept: */*\r\n");
        }
        if !has_custom("accept-encoding") {
            req.push_str("Accept-Encoding: gzip, deflate\r\n");
        }
        for (k, v) in &extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");

        tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
            .await
            .context("timeout writing subscription HTTP request")??;
        tokio::time::timeout(timeout, stream.flush())
            .await
            .context("timeout flushing subscription HTTP request")??;

        let resp = tokio::time::timeout(timeout, read_response_capped(&mut stream, MAX_RESPONSE_BYTES))
            .await
            .context("timeout reading subscription HTTP response")??;

        let hdr_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response from subscription '{current}'"))?;
        let head = String::from_utf8_lossy(&resp[..hdr_end]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);

        let mut headers_map: Vec<(String, String)> = Vec::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers_map.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let get_hdr = |name: &str| -> Option<&str> {
            headers_map
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = get_hdr("location") {
                if redirect == MAX_REDIRECTS {
                    bail!("too many redirects ({MAX_REDIRECTS}) fetching subscription '{url_str}'");
                }
                current = u
                    .join(loc)
                    .with_context(|| format!("resolving redirect Location '{loc}'"))?
                    .to_string();
                continue;
            }
        }

        let is_chunked = get_hdr("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let raw_body = &resp[hdr_end + 4..];
        let body_bytes = if is_chunked {
            decode_chunked(raw_body)
        } else {
            raw_body.to_vec()
        };
        let body_bytes = decompress_body(get_hdr("content-encoding"), body_bytes)?;
        let body_text = String::from_utf8(body_bytes)
            .context("subscription response body is not valid UTF-8")?;

        if !(200..300).contains(&status) {
            let preview: String = body_text.trim().chars().take(160).collect();
            bail!("HTTP {status} fetching subscription '{current}' (User-Agent='{user_agent}'): {preview}");
        }

        let title = get_hdr("profile-title").map(decode_profile_title);
        let userinfo = get_hdr("subscription-userinfo").and_then(SubscriptionUserInfo::parse);

        let (payload, skipped_links) = parse_subscription_body(&body_text)?;
        let result = SubscriptionResult {
            url: url_str.trim().to_string(),
            user_agent,
            title,
            userinfo,
            payload,
            skipped_links,
        };
        let count = result.all_links().map(|v| v.len()).unwrap_or(0);
        log_info!(
            "config/sub",
            "loaded subscription ({count} node(s), ua='{}') from {}",
            result.user_agent,
            result.url
        );
        return Ok(result);
    }

    bail!("too many redirects fetching subscription '{url_str}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS_A: &str = "vless://00000000-0000-4000-8000-000000000001@de.example.com:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234&flow=xtls-rprx-vision&type=tcp#Germany";
    const VLESS_B: &str = "vless://00000000-0000-4000-8000-000000000002@fi.example.com:443?security=tls&sni=fi.example.com&type=ws&host=fi.example.com&path=%2Fws#Finland";

    #[test]
    fn resolves_default_xray_singbox_and_custom_headers() {
        let def = SubscriptionOptions::default();
        let (ua, extra) = def.resolve_headers().unwrap();
        assert_eq!(ua, DEFAULT_XRAY_UA);
        assert!(extra.is_empty());

        let sb = SubscriptionOptions {
            headers: vec!["sing-box".into()],
            ..Default::default()
        };
        let (ua, extra) = sb.resolve_headers().unwrap();
        assert_eq!(ua, DEFAULT_SINGBOX_UA);
        assert!(extra.is_empty());

        let custom_ua_and_hdr = SubscriptionOptions {
            headers: vec![
                "v2rayNG/1.9.16".into(),
                "X-Custom-Token: secret-123".into(),
            ],
            ..Default::default()
        };
        let (ua, extra) = custom_ua_and_hdr.resolve_headers().unwrap();
        assert_eq!(ua, "v2rayNG/1.9.16");
        assert_eq!(
            extra,
            vec![("X-Custom-Token".into(), "secret-123".into())]
        );

        let explicit_ua_hdr = SubscriptionOptions {
            headers: vec!["User-Agent: singbox".into(), "Accept-Language: en-US".into()],
            ..Default::default()
        };
        let (ua, extra) = explicit_ua_hdr.resolve_headers().unwrap();
        assert_eq!(ua, DEFAULT_SINGBOX_UA);
        assert_eq!(extra, vec![("Accept-Language".into(), "en-US".into())]);
    }

    #[test]
    fn rejects_crlf_injection_in_custom_headers() {
        let opts = SubscriptionOptions {
            headers: vec!["X-Bad: val\r\nInjected: 1".into()],
            ..Default::default()
        };
        assert!(opts.resolve_headers().is_err());
    }

    #[test]
    fn parses_base64_and_plain_subscription_bodies_and_selects_nodes() {
        let trojan = "trojan://pass@t.example.com:443?sni=t.example.com#TrojanNode";
        let ss = "ss://2022-blake3-aes-128-gcm:EREREREREREREREREREREQ%3D%3D@s.example.com:8388#SSNode";
        let hy2 = "hy2://pass@h.example.com:443?sni=h.example.com#Hy2Node";
        let plain = format!("{VLESS_A}\ntuic://pass@u.example.com:443#Skipped\n{VLESS_B}\n{trojan}\n{ss}\n{hy2}\n");
        let encoded = STANDARD.encode(plain.as_bytes());

        let (payload, skipped) = parse_subscription_body(&encoded).unwrap();
        assert_eq!(skipped, 1);
        let res = SubscriptionResult {
            url: "https://sub.example.com/tok".into(),
            user_agent: DEFAULT_XRAY_UA.into(),
            title: Some(decode_profile_title("base64:TXkgU3Vi")),
            userinfo: SubscriptionUserInfo::parse(
                "upload=1048576; download=2097152; total=10737418240; expire=1799999999",
            ),
            payload,
            skipped_links: skipped,
        };
        assert_eq!(res.title.as_deref(), Some("My Sub"));
        assert_eq!(res.userinfo.as_ref().unwrap().upload, Some(1_048_576));
        assert_eq!(res.select_link(None).unwrap().name(), "Germany");
        assert_eq!(res.select_link(Some("2")).unwrap().name(), "Finland");
        assert_eq!(res.select_link(Some("fin")).unwrap().name(), "Finland");
        assert_eq!(res.select_link(Some("3")).unwrap().name(), "TrojanNode");
        assert_eq!(res.select_link(Some("4")).unwrap().name(), "SSNode");
        assert_eq!(res.select_link(Some("5")).unwrap().name(), "Hy2Node");
        assert!(res.select_link(Some("99")).is_err());
    }

    #[test]
    fn parses_singbox_json_subscription_body() {
        let sb = r#"{
            "outbounds": [
                { "type": "selector", "tag": "proxy", "outbounds": ["DE", "FI"] },
                { "type": "vless", "tag": "DE", "server": "de.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001" },
                { "type": "vless", "tag": "FI", "server": "fi.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000002" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "proxy" }
        }"#;
        let (payload, skipped) = parse_subscription_body(sb).unwrap();
        assert_eq!(skipped, 0);
        assert!(matches!(payload, SubscriptionPayload::SingBox(_)));
        let res = SubscriptionResult {
            url: "https://sub.example.com/sb".into(),
            user_agent: DEFAULT_SINGBOX_UA.into(),
            title: None,
            userinfo: None,
            payload,
            skipped_links: 0,
        };
        assert_eq!(res.select_link(None).unwrap().name(), "DE");
        assert_eq!(res.select_link(Some("FI")).unwrap().name(), "FI");
    }
}

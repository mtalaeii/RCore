//! Pure-Rust DNS-over-TCP proxy + in-memory cache + reverse IP->domain table +
//! RAII `/etc/resolv.conf` guard.
//!
//! Why DNS-over-TCP through the proxy tunnel?
//! 1. Defeats ISP DNS poisoning (e.g. fake `10.10.34.*` responses) because DNS
//!    queries never touch the local router or ISP resolver.
//! 2. Works on 100% of VMess/proxy servers even if the server drops UDP.
//! 3. Records resolved A/AAAA IPs -> domain names in `IpDomainMap` so TUN
//!    routing rules (`geosite-ir`, `domain`, `domain_suffix`) match in L3 TUN mode!
//! 4. Supports `dns.local_domains` / `local_domain_suffixes` (from sing-box
//!    `dns.rules -> local-dns`) by resolving them directly via the `direct` outbound.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::unix::fs as unix_fs;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::common::TargetAddr;
use crate::config::DnsConfig;
use crate::log::format_error_chain;
use crate::outbound::Outbound;
use crate::router::Router;
#[cfg(target_os = "linux")]
use crate::log_info;
use crate::{log_debug, log_trace, log_warn};

const CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_IP_DOMAIN_ENTRIES: usize = 4096;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Reverse mapping from resolved IP addresses to the queried domain name,
/// shared between `DnsProxy` and the TUN TCP/UDP stack so `geosite` and
/// `domain` rules work in L3 TUN mode.
pub type IpDomainMap = Arc<RwLock<HashMap<IpAddr, String>>>;

struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

/// Pure-Rust DNS resolver that forwards raw DNS queries over TCP (`RFC 1035`)
/// through `Router` to clean upstream resolvers (`1.1.1.1:53`, `8.8.8.8:53`),
/// and routes configured `local_domains` via the direct outbound.
pub struct DnsProxy {
    router: Arc<Router>,
    upstreams: Vec<SocketAddr>,
    local_domains: Vec<String>,
    local_domain_suffixes: Vec<String>,
    ip_domains: IpDomainMap,
    cache: Mutex<HashMap<Vec<u8>, CacheEntry>>,
}

impl DnsProxy {
    pub fn new(
        router: Arc<Router>,
        upstreams: Vec<SocketAddr>,
        dns_cfg: DnsConfig,
        ip_domains: IpDomainMap,
    ) -> Self {
        let upstreams = if upstreams.is_empty() {
            vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ]
        } else {
            upstreams
        };
        Self {
            router,
            upstreams,
            local_domains: dns_cfg
                .local_domains
                .into_iter()
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            local_domain_suffixes: dns_cfg
                .local_domain_suffixes
                .into_iter()
                .map(|s| s.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            ip_domains,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn is_local_domain(&self, qname: &str) -> bool {
        let dl = qname.trim_end_matches('.').to_ascii_lowercase();
        if self.local_domains.iter().any(|x| *x == dl) {
            return true;
        }
        self.local_domain_suffixes
            .iter()
            .any(|suf| dl == *suf || dl.ends_with(&format!(".{suf}")))
    }

    /// Extract `(question_bytes, qname_lowercase, qtype)` from a raw DNS query.
    fn parse_query_key(query: &[u8]) -> Option<(Vec<u8>, String, u16)> {
        if query.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount == 0 {
            return None;
        }
        let mut i = 12;
        let mut labels = Vec::new();
        while i < query.len() {
            let len = query[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            if len >= 64 || i + len > query.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&query[i..i + len]).to_ascii_lowercase());
            i += len;
        }
        if i + 4 > query.len() {
            return None;
        }
        let end = i + 4; // QTYPE (2) + QCLASS (2)
        let qtype = u16::from_be_bytes([query[i], query[i + 1]]);
        Some((query[12..end].to_vec(), labels.join("."), qtype))
    }

    /// Skip a DNS domain name (supporting RFC 1035 compression pointers `0xC0`).
    fn skip_dns_name(msg: &[u8], mut offset: usize) -> Option<usize> {
        let mut steps = 0usize;
        while offset < msg.len() {
            steps += 1;
            if steps > 128 {
                return None;
            }
            let b = msg[offset];
            if b == 0 {
                return Some(offset + 1);
            }
            if (b & 0xC0) == 0xC0 {
                return (offset + 2 <= msg.len()).then_some(offset + 2);
            }
            let len = b as usize;
            if len >= 64 || offset + 1 + len > msg.len() {
                return None;
            }
            offset += 1 + len;
        }
        None
    }

    /// Parse all `A` (type 1) and `AAAA` (type 28) IPs from a raw DNS response packet.
    pub fn extract_answer_ips(resp: &[u8]) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        if resp.len() < 12 {
            return ips;
        }
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
        let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
        let mut off = 12usize;

        for _ in 0..qdcount {
            let Some(next) = Self::skip_dns_name(resp, off) else {
                return ips;
            };
            if next + 4 > resp.len() {
                return ips;
            }
            off = next + 4;
        }

        for _ in 0..ancount {
            let Some(next) = Self::skip_dns_name(resp, off) else {
                break;
            };
            if next + 10 > resp.len() {
                break;
            }
            let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
            let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > resp.len() {
                break;
            }
            if rtype == 1 && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    resp[rdata_start],
                    resp[rdata_start + 1],
                    resp[rdata_start + 2],
                    resp[rdata_start + 3],
                )));
            } else if rtype == 28 && rdlen == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&resp[rdata_start..rdata_end]);
                ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            }
            off = rdata_end;
        }
        ips
    }

    fn record_answer_ips(&self, qname: &str, resp: &[u8]) {
        if qname.is_empty() {
            return;
        }
        let ips = Self::extract_answer_ips(resp);
        if ips.is_empty() {
            return;
        }
        if let Ok(mut map) = self.ip_domains.write() {
            if map.len() >= MAX_IP_DOMAIN_ENTRIES {
                map.clear();
            }
            for ip in ips {
                map.insert(ip, qname.to_string());
            }
        }
    }

    /// Resolve a raw DNS wire-format query (UDP payload) via DNS-over-TCP through the proxy
    /// (or directly via `direct-out` for configured `local_domains`).
    pub async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>> {
        if query.len() < 12 {
            bail!("DNS query too short");
        }
        let tx_id = [query[0], query[1]];
        let parsed = Self::parse_query_key(query);

        // 1. Check in-memory cache first.
        if let Some((ref key, ref qname, qtype)) = parsed {
            let now = Instant::now();
            let cache = self.cache.lock().await;
            if let Some(entry) = cache.get(key) {
                if entry.expires_at > now && entry.response.len() >= 2 {
                    let mut resp = entry.response.clone();
                    resp[0] = tx_id[0];
                    resp[1] = tx_id[1];
                    self.record_answer_ips(qname, &resp);
                    log_trace!("tun/dns", "cache hit for {qname} (qtype={qtype})");
                    return Ok(resp);
                }
            }
        }

        // 2. Choose outbound: direct for `local_domains`, otherwise proxy router.
        let use_local = parsed
            .as_ref()
            .map(|(_, qname, _)| self.is_local_domain(qname))
            .unwrap_or(false);
        let direct_ob = if use_local {
            self.router.direct_outbound().map(|(_, ob)| ob)
        } else {
            None
        };

        // 3. Query upstream DNS servers.
        let mut last_err = anyhow!("no DNS upstreams configured");
        for &upstream in &self.upstreams {
            let res = if let Some(ref dob) = direct_ob {
                // Local DNS: try direct UDP first (fast), fall back to direct TCP.
                match timeout(DNS_TIMEOUT, Self::query_udp_via(dob, upstream, query)).await {
                    Ok(Ok(r)) => Ok(Ok(r)),
                    _ => timeout(DNS_TIMEOUT, Self::query_tcp_via(dob, upstream, query)).await,
                }
            } else {
                timeout(DNS_TIMEOUT, self.query_tcp(upstream, query)).await
            };

            match res {
                Ok(Ok(resp)) => {
                    if let Some((key, qname, qtype)) = parsed {
                        self.record_answer_ips(&qname, &resp);
                        let via = if direct_ob.is_some() { "local direct" } else { "proxy TCP" };
                        log_debug!("tun/dns", "resolved {qname} (qtype={qtype}) via {upstream} ({via})");
                        let mut cache = self.cache.lock().await;
                        if cache.len() >= MAX_CACHE_ENTRIES {
                            let now = Instant::now();
                            cache.retain(|_, v| v.expires_at > now);
                            if cache.len() >= MAX_CACHE_ENTRIES {
                                cache.clear();
                            }
                        }
                        cache.insert(
                            key,
                            CacheEntry {
                                response: resp.clone(),
                                expires_at: Instant::now() + CACHE_TTL,
                            },
                        );
                    }
                    return Ok(resp);
                }
                Ok(Err(e)) => {
                    log_warn!(
                        "tun/dns",
                        "upstream {upstream} failed for {}: {}",
                        parsed
                            .as_ref()
                            .map(|(_, n, t)| format!("{n} (qtype={t})"))
                            .unwrap_or_else(|| "?".into()),
                        format_error_chain(&e)
                    );
                    last_err = e;
                }
                Err(_) => {
                    log_warn!(
                        "tun/dns",
                        "upstream {upstream} timed out after {}s",
                        DNS_TIMEOUT.as_secs()
                    );
                    last_err = anyhow!("DNS query to {upstream} timed out after {}s", DNS_TIMEOUT.as_secs());
                }
            }
        }
        Err(last_err)
    }

    async fn query_udp_via(
        ob: &Arc<dyn Outbound>,
        upstream: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let target = TargetAddr::Ip(upstream);
        let conn = ob.connect_udp(&target).await?;
        conn.send(query).await?;
        let resp = conn.recv().await?;
        if resp.len() < 12 {
            bail!("invalid DNS UDP reply length {}", resp.len());
        }
        Ok(resp)
    }

    async fn query_tcp_via(
        ob: &Arc<dyn Outbound>,
        upstream: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let target = TargetAddr::Ip(upstream);
        let mut stream = ob.connect_tcp(&target).await?;

        let len = u16::try_from(query.len()).context("DNS query > 65535 bytes")?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);

        stream.write_all(&framed).await?;
        stream.flush().await?;

        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen).await?;
        let resp_len = u16::from_be_bytes(rlen) as usize;
        if resp_len < 12 || resp_len > 65535 {
            bail!("invalid DNS TCP reply length {resp_len}");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }

    async fn query_tcp(&self, upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
        let target = TargetAddr::Ip(upstream);
        let mut stream = self.router.connect_tcp(&target).await?;

        let len = u16::try_from(query.len()).context("DNS query > 65535 bytes")?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);

        stream.write_all(&framed).await?;
        stream.flush().await?;

        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen).await?;
        let resp_len = u16::from_be_bytes(rlen) as usize;
        if resp_len < 12 || resp_len > 65535 {
            bail!("invalid DNS TCP reply length {resp_len}");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }
}

#[cfg(target_os = "linux")]
const RESOLV_MARKER: &str = "# Managed temporarily by rcore TUN";
#[cfg(target_os = "linux")]
const BACKUP_FILE: &str = "/run/rcore-resolv.conf.bak";
#[cfg(target_os = "linux")]
const BACKUP_LINK: &str = "/run/rcore-resolv.conf.link";

/// Recover `/etc/resolv.conf` if a previous `rcore --tun` instance crashed or was
/// killed with `SIGKILL` before restoring it. Must run BEFORE resolving proxy hosts!
#[cfg(target_os = "linux")]
pub fn recover_stale_resolv_conf() {
    let path = Path::new("/etc/resolv.conf");
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    if !text.contains(RESOLV_MARKER) {
        return;
    }

    if let Ok(target) = fs::read_to_string(BACKUP_LINK) {
        let target = target.trim();
        if !target.is_empty() {
            let _ = fs::remove_file(path);
            if unix_fs::symlink(target, path).is_ok() {
                let _ = fs::remove_file(BACKUP_LINK);
                log_warn!(
                    "tun/dns",
                    "recovered stale /etc/resolv.conf symlink -> {target} from previous unclean exit"
                );
                return;
            }
        }
    }
    if let Ok(bytes) = fs::read(BACKUP_FILE) {
        if fs::write(path, bytes).is_ok() {
            let _ = fs::remove_file(BACKUP_FILE);
            log_warn!(
                "tun/dns",
                "recovered stale /etc/resolv.conf from {BACKUP_FILE} after previous unclean exit"
            );
            return;
        }
    }
    // No backup left (e.g. after reboot with /run cleared): write safe bootstrap DNS.
    if fs::write(path, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n").is_ok() {
        log_warn!(
            "tun/dns",
            "found stale rcore /etc/resolv.conf with no backup; reset to bootstrap DNS (1.1.1.1, 8.8.8.8)"
        );
    }
}

#[cfg(target_os = "macos")]
pub fn recover_stale_resolv_conf() {
    crate::inbound::tun::macos_net::recover_stale_dns();
}

#[cfg(windows)]
pub fn recover_stale_resolv_conf() {
    crate::inbound::tun::win_net::recover_stale_dns_policy();
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn recover_stale_resolv_conf() {}

#[cfg(target_os = "linux")]
enum SavedResolvConf {
    Symlink(PathBuf),
    File(Vec<u8>),
    Absent,
}

/// RAII guard for `/etc/resolv.conf`.
/// Safely unlinks any existing symlink (e.g. `systemd-resolved`) before writing
/// so systemd's runtime file is never mutated, persists a backup in `/run` for
/// crash recovery, and restores the exact previous symlink or file on `Drop`.
#[cfg(target_os = "linux")]
pub struct ResolvConfGuard {
    path: PathBuf,
    saved: Option<SavedResolvConf>,
}

#[cfg(target_os = "linux")]
impl ResolvConfGuard {
    pub fn install(dns4: Ipv4Addr, dns6: Option<Ipv6Addr>) -> Result<Self> {
        // Never back up our own temporary resolv.conf if a stale one somehow remained.
        recover_stale_resolv_conf();

        let path = PathBuf::from("/etc/resolv.conf");
        let saved = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&path).context("reading /etc/resolv.conf symlink")?;
                    let _ = fs::write(BACKUP_LINK, target.to_string_lossy().as_bytes());
                    let _ = fs::remove_file(BACKUP_FILE);
                    fs::remove_file(&path).context("unlinking /etc/resolv.conf symlink")?;
                    SavedResolvConf::Symlink(target)
                } else {
                    let bytes = fs::read(&path).context("reading /etc/resolv.conf")?;
                    let _ = fs::write(BACKUP_FILE, &bytes);
                    let _ = fs::remove_file(BACKUP_LINK);
                    SavedResolvConf::File(bytes)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SavedResolvConf::Absent,
            Err(e) => return Err(e).context("inspecting /etc/resolv.conf"),
        };

        let mut content = format!(
            "{RESOLV_MARKER} (restored automatically on exit)\nnameserver {dns4}\n"
        );
        if let Some(ip6) = dns6 {
            content.push_str(&format!("nameserver {ip6}\n"));
        }
        fs::write(&path, content).context("writing /etc/resolv.conf")?;
        log_info!("tun/dns", "backed up original /etc/resolv.conf to /run");
        Ok(Self {
            path,
            saved: Some(saved),
        })
    }

    pub fn restore(&mut self) {
        let Some(saved) = self.saved.take() else {
            return;
        };
        let p: &Path = &self.path;
        match saved {
            SavedResolvConf::Symlink(target) => {
                let _ = fs::remove_file(p);
                let _ = unix_fs::symlink(target, p);
            }
            SavedResolvConf::File(bytes) => {
                let _ = fs::write(p, bytes);
            }
            SavedResolvConf::Absent => {
                let _ = fs::remove_file(p);
            }
        }
        let _ = fs::remove_file(BACKUP_FILE);
        let _ = fs::remove_file(BACKUP_LINK);
    }
}

#[cfg(target_os = "linux")]
impl Drop for ResolvConfGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal RFC 1035 DNS A query for `domain`.
    pub fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        q
    }

    #[test]
    fn parses_dns_question_key() {
        let q = build_dns_a_query(0x1234, "example.com");
        let (key, qname, qtype) = DnsProxy::parse_query_key(&q).unwrap();
        assert_eq!(qname, "example.com");
        assert_eq!(qtype, 1);
        assert_eq!(key, q[12..]);
    }

    #[test]
    fn extracts_a_and_aaaa_answers() {
        // Construct a DNS response with 1 question (`app.example.com`) and 2 answers (A + AAAA)
        let mut resp = build_dns_a_query(0x1234, "app.example.com");
        resp[2] = 0x81; // QR=1
        resp[3] = 0x80;
        resp[7] = 0x02; // ANCOUNT = 2

        // Answer 1: pointer 0xC00C, TYPE=A (1), CLASS=IN (1), TTL=60, RDLEN=4, 198.51.100.42
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04]);
        resp.extend_from_slice(&[198, 51, 100, 42]);

        // Answer 2: pointer 0xC00C, TYPE=AAAA (28), CLASS=IN (1), TTL=60, RDLEN=16, 2001:db8::1
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x10]);
        resp.extend_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());

        let ips = DnsProxy::extract_answer_ips(&resp);
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            ]
        );
    }
}

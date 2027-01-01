//! 100% pure-Rust DNS-tunneling core (`DNSTT` / `NoizDNS` / `VayDNS` / `Slipstream` / `SlipNet`):
//! - RFC 1035 DNS wire encoder/decoder (Base32 lowercase no-pad QNAME label splitting, EDNS0 `OPT 1232`,
//!   multi-string TXT answer extraction)
//! - Multi-transport DNS sender: UDP (with strict TUN interface pinning), TCP (RFC 1035), DoT (RFC 7858), DoH (RFC 8484)
//! - Multi-resolver failover / round-robin pool
//! - SOCKS5 client handshake inside tunneled streams (RFC 1928 + RFC 1929 auth)
//! - Built-in parallel DNS Resolver Scanner (`scan_resolvers`) for finding working TXT resolvers during outages

pub mod dnc;
pub mod dnstt;
pub mod kcp;
pub mod noise_nk;
pub mod slipstream;
pub mod smux;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use url::Url;

use crate::common::{bind_udp, dial_tcp, BoxStream, TargetAddr};
use crate::transport::tls::wrap_tls;
use crate::{log_debug, log_info};

pub use dnc::DncOutbound;
pub use dnstt::DnsttOutbound;
pub use slipstream::SlipstreamOutbound;

/// How DNS queries are carried to the recursive resolver(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsTransport {
    /// Direct UDP DNS (`resolver_ip:53`, supports multiple resolvers with round-robin/failover).
    Udp(Vec<SocketAddr>),
    /// Plain DNS-over-TCP (RFC 1035 §4.2.2, 2-byte big-endian length prefix, e.g. `tcp://resolver_ip:53`).
    Tcp(Vec<SocketAddr>),
    /// DNS-over-TLS (RFC 7858, e.g. `1.1.1.1:853` with SNI `cloudflare-dns.com`).
    Dot {
        addr: SocketAddr,
        sni: String,
    },
    /// DNS-over-HTTPS (RFC 8484, e.g. `https://dns.google/dns-query`).
    Doh {
        #[allow(dead_code)]
        url: String,
        host: String,
        port: u16,
        path: String,
        resolved: SocketAddr,
    },
}

// ============================================================================
// 1. RFC 4648 Base32 (lowercase, no padding) & DNS Wire Codec
// ============================================================================

const BASE32_ALPHA: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn base32_encode_lower_nopad(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8 + 4) / 5);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHA[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHA[idx] as char);
    }
    out
}

#[allow(dead_code)]
pub fn base32_decode_nopad(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let val = match b {
            b'a'..=b'z' => b - b'a',
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            b'=' | b'.' => continue,
            other => bail!("invalid base32 char '{other}'"),
        };
        buf = (buf << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Compute the maximum raw byte capacity that fits inside a DNS QNAME under `domain`
/// (exact match to `dnstt-client`'s `dnsNameCapacity(domain)`).
pub fn dns_name_capacity(domain: &str) -> usize {
    let suffix_wire_len: usize = domain
        .trim_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| 1 + l.len())
        .sum::<usize>()
        + 1; // trailing root 0x00
    let rem = 255usize.saturating_sub(suffix_wire_len);
    let full_labels = rem / 64;
    let partial = (rem % 64).saturating_sub(1);
    let max_b32_chars = full_labels * 63 + partial;
    (max_b32_chars * 5) / 8
}

/// Build an RFC 1035 DNS TXT query carrying `raw_payload` Base32-encoded in subdomain
/// labels under `domain`, plus an EDNS0 OPT record advertising 1232-byte UDP responses.
/// Returns `(tx_id, wire_query_bytes)`.
pub fn build_dns_txt_query(
    domain: &str,
    raw_payload: &[u8],
    randomize_case: bool,
) -> Result<(u16, Vec<u8>)> {
    let b32 = base32_encode_lower_nopad(raw_payload);
    let tx_id: u16 = rand::thread_rng().gen();

    let mut pkt = Vec::with_capacity(512);
    // Header (12 bytes): ID | Flags=0x0100 (RD=1) | QD=1 | AN=0 | NS=0 | AR=1
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    // Question QNAME: base32 chunks (<= 63 chars each) + tunnel domain labels + root 0x00
    let mut rng = rand::thread_rng();
    for chunk in b32.as_bytes().chunks(63) {
        pkt.push(chunk.len() as u8);
        if randomize_case {
            for &ch in chunk {
                if ch.is_ascii_lowercase() && rng.gen_bool(0.5) {
                    pkt.push(ch.to_ascii_uppercase());
                } else {
                    pkt.push(ch);
                }
            }
        } else {
            pkt.extend_from_slice(chunk);
        }
    }
    for label in domain.trim_matches('.').split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            bail!("DNS tunnel domain label '{}' exceeds 63 bytes", label);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label

    if pkt.len() - 12 > 255 {
        bail!("encoded DNS QNAME exceeds 255 bytes ({}B)", pkt.len() - 12);
    }

    // QTYPE = TXT (16), QCLASS = IN (1)
    pkt.extend_from_slice(&16u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    // EDNS0 OPT RR: root(0x00) | TYPE=41 | UDP_SIZE=1232 | EXT_RCODE/VER/FLAGS=0 | RDLEN=0
    pkt.push(0x00);
    pkt.extend_from_slice(&41u16.to_be_bytes());
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    Ok((tx_id, pkt))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() {
            bail!("truncated DNS name");
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            bail!("DNS name label loop");
        }
    }
}

/// Parse an RFC 1035 DNS response and extract the concatenated raw bytes of the
/// first `TXT` answer record (or empty Vec if no TXT answers / non-fatal empty reply).
pub fn parse_dns_txt_response(pkt: &[u8], expected_tx_id: Option<u16>) -> Result<Vec<u8>> {
    if pkt.len() < 12 {
        bail!("DNS response too short ({}B)", pkt.len());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if let Some(exp) = expected_tx_id {
        if tx_id != exp {
            bail!("DNS tx_id mismatch (got {tx_id:#06x}, expected {exp:#06x})");
        }
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        // NXDOMAIN / SERVFAIL / REFUSED
        bail!("DNS response error rcode={rcode}");
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            bail!("truncated DNS question");
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            bail!("truncated DNS answer header");
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            bail!("truncated DNS answer RDATA");
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rtype == 16 && rclass == 1 {
            // TXT RDATA = sequence of <u8 len><bytes> character-strings
            let mut p = 0usize;
            while p < rdata.len() {
                let slen = rdata[p] as usize;
                p += 1;
                if p + slen > rdata.len() {
                    break;
                }
                out.extend_from_slice(&rdata[p..p + slen]);
                p += slen;
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

// ============================================================================
// 2. Multi-Transport DNS Exchanger (UDP + TCP + DoT + DoH with Health & Probe)
// ============================================================================

fn parse_dns_probe_rcode(pkt: &[u8], expected_tx_id: u16) -> Result<u8> {
    if pkt.len() < 12 {
        bail!("DNS probe response too short ({}B)", pkt.len());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        bail!("DNS probe tx_id mismatch");
    }
    if (pkt[2] & 0x80) == 0 {
        bail!("DNS probe packet is not a response");
    }
    Ok(pkt[3] & 0x0f)
}

async fn probe_resolver_once(
    addr: SocketAddr,
    is_tcp: bool,
    bind_iface: Option<String>,
    query: Vec<u8>,
    tx_id: u16,
    timeout: Duration,
) -> Result<u8> {
    if is_tcp {
        tokio::time::timeout(timeout, async {
            let mut tcp = dial_tcp(addr, bind_iface.as_deref()).await?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(&query);
            tcp.write_all(&framed).await?;
            tcp.flush().await?;
            let mut lb = [0u8; 2];
            tcp.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if rlen > 8192 {
                bail!("TCP DNS probe response too large ({rlen}B)");
            }
            let mut resp = vec![0u8; rlen];
            tcp.read_exact(&mut resp).await?;
            parse_dns_probe_rcode(&resp, tx_id)
        })
        .await
        .map_err(|_| anyhow!("TCP DNS probe to {addr} timed out"))?
    } else {
        let sock: UdpSocket = bind_udp(addr.is_ipv6(), bind_iface.as_deref()).await?;
        sock.connect(addr).await?;
        sock.send(&query).await?;
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("UDP DNS probe to {addr} timed out"))??;
        parse_dns_probe_rcode(&buf[..n], tx_id)
    }
}

pub struct DnsExchanger {
    transport: DnsTransport,
    bind_iface: Option<String>,
    rr_idx: AtomicUsize,
    preferred_idx: AtomicUsize,
    resolver_fails: Vec<AtomicUsize>,
}

impl DnsExchanger {
    pub fn new(transport: DnsTransport, bind_iface: Option<String>) -> Arc<Self> {
        let count = match &transport {
            DnsTransport::Udp(v) | DnsTransport::Tcp(v) => v.len(),
            DnsTransport::Dot { .. } | DnsTransport::Doh { .. } => 0,
        };
        let resolver_fails = (0..count).map(|_| AtomicUsize::new(0)).collect();
        Arc::new(Self {
            transport,
            bind_iface,
            rr_idx: AtomicUsize::new(0),
            preferred_idx: AtomicUsize::new(0),
            resolver_fails,
        })
    }

    fn mark_success(&self, idx: usize) {
        if let Some(slot) = self.resolver_fails.get(idx) {
            slot.store(0, Ordering::Relaxed);
        }
    }

    fn mark_failure(&self, idx: usize, weight: usize) {
        if let Some(slot) = self.resolver_fails.get(idx) {
            let prev = slot.load(Ordering::Relaxed);
            slot.store(prev.saturating_add(weight).min(16), Ordering::Relaxed);
        }
    }

    fn pick_preferred_idx(&self, len: usize) -> usize {
        if len <= 1 {
            return 0;
        }
        let pref = self.preferred_idx.load(Ordering::Relaxed) % len;
        if self.resolver_fails[pref].load(Ordering::Relaxed) == 0 {
            return pref;
        }
        let mut best_idx = pref;
        let mut best_fails = self.resolver_fails[pref].load(Ordering::Relaxed);
        for off in 1..len {
            let idx = (pref + off) % len;
            let fails = self.resolver_fails[idx].load(Ordering::Relaxed);
            if fails < best_fails {
                best_fails = fails;
                best_idx = idx;
                if fails == 0 {
                    break;
                }
            }
        }
        self.preferred_idx.store(best_idx, Ordering::Relaxed);
        best_idx
    }

    fn pick_healthy_rr_idx(&self, len: usize) -> usize {
        if len <= 1 {
            return 0;
        }
        let seq = self.rr_idx.fetch_add(1, Ordering::Relaxed);
        let pref = self.preferred_idx.load(Ordering::Relaxed) % len;
        let mut healthy = Vec::with_capacity(len);
        let mut unhealthy = Vec::with_capacity(len);
        for off in 0..len {
            let idx = (pref + off) % len;
            if self.resolver_fails[idx].load(Ordering::Relaxed) == 0 {
                healthy.push(idx);
            } else {
                unhealthy.push(idx);
            }
        }
        if !healthy.is_empty() {
            // Periodically test one unhealthy resolver so recovered resolvers rejoin automatically.
            if !unhealthy.is_empty() && seq % 32 == 31 {
                return unhealthy[(seq / 32) % unhealthy.len()];
            }
            return healthy[seq % healthy.len()];
        }
        // All resolvers have failures: pick one with minimum failures, rotating ties.
        let min_fails = self
            .resolver_fails
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .min()
            .unwrap_or(0);
        let start = (pref + seq) % len;
        for off in 0..len {
            let idx = (start + off) % len;
            if self.resolver_fails[idx].load(Ordering::Relaxed) == min_fails {
                return idx;
            }
        }
        pref
    }

    /// Parallel lightweight probe of all configured UDP/TCP resolvers (matching
    /// `slipstream-client`'s `probe_resolvers`), selecting the fastest responsive
    /// resolver as primary and deprioritizing unreachable/blocked resolvers before
    /// starting a tunnel handshake.
    pub async fn probe_resolvers(&self, domain: &str) {
        let (resolvers, is_tcp) = match &self.transport {
            DnsTransport::Udp(v) if v.len() > 1 => (v.clone(), false),
            DnsTransport::Tcp(v) if v.len() > 1 => (v.clone(), true),
            _ => return,
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Result<u8>, u64)>(resolvers.len());
        let probe_timeout = Duration::from_millis(2000);
        for (idx, &addr) in resolvers.iter().enumerate() {
            let Ok((tx_id, query)) = build_dns_txt_query(domain, &[], false) else {
                continue;
            };
            let iface = self.bind_iface.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let started = Instant::now();
                let res = probe_resolver_once(addr, is_tcp, iface, query, tx_id, probe_timeout).await;
                let rtt_ms = started.elapsed().as_millis() as u64;
                let _ = tx_c.send((idx, addr, res, rtt_ms)).await;
            });
        }
        drop(tx);

        let mut ok_list: Vec<(usize, SocketAddr, u64, u8)> = Vec::new();
        let mut first_ok_at: Option<Instant> = None;
        let overall_deadline = Instant::now() + probe_timeout;

        while ok_list.len() < resolvers.len() {
            let now = Instant::now();
            let wait_until = match first_ok_at {
                Some(t) => (t + Duration::from_millis(300)).min(overall_deadline),
                None => overall_deadline,
            };
            if now >= wait_until {
                break;
            }
            match tokio::time::timeout(wait_until - now, rx.recv()).await {
                Ok(Some((idx, addr, Ok(rcode), rtt_ms))) if rcode == 0 || rcode == 3 => {
                    if first_ok_at.is_none() {
                        first_ok_at = Some(Instant::now());
                    }
                    ok_list.push((idx, addr, rtt_ms, rcode));
                }
                Ok(Some((_idx, addr, Ok(rcode), rtt_ms))) => {
                    log_debug!(
                        "dnstunnel",
                        "resolver probe {addr} returned rcode={rcode} ({rtt_ms}ms) — deprioritizing"
                    );
                }
                Ok(Some((_idx, addr, Err(e), _rtt_ms))) => {
                    log_debug!("dnstunnel", "resolver probe {addr} failed: {e}");
                }
                Ok(None) | Err(_) => break,
            }
        }

        if ok_list.is_empty() {
            log_debug!(
                "dnstunnel",
                "no resolver answered probe for '{domain}' within {}ms; keeping configured order",
                probe_timeout.as_millis()
            );
            return;
        }

        ok_list.sort_by_key(|&(_, _, rtt_ms, _)| rtt_ms);
        for slot in &self.resolver_fails {
            slot.store(3, Ordering::Relaxed);
        }
        for &(idx, _, _, _) in &ok_list {
            self.mark_success(idx);
        }
        let (best_idx, best_addr, best_rtt, _) = ok_list[0];
        self.preferred_idx.store(best_idx, Ordering::Relaxed);
        log_info!(
            "dnstunnel",
            "probed {}/{} working DNS resolvers for '{}' — primary {} ({}ms)",
            ok_list.len(),
            resolvers.len(),
            domain,
            best_addr,
            best_rtt
        );
    }

    /// Exchange a DNS query using the fastest healthy primary resolver (ideal for
    /// QUIC-over-DNS handshakes to avoid cross-resolver packet reordering), failing
    /// over immediately if the primary errors or times out.
    pub async fn exchange_preferred(
        &self,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        self.exchange_inner(query, tx_id, timeout, true).await
    }

    pub async fn exchange(&self, query: &[u8], tx_id: u16, timeout: Duration) -> Result<Vec<u8>> {
        self.exchange_inner(query, tx_id, timeout, false).await
    }

    async fn exchange_inner(
        &self,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
        pin_preferred: bool,
    ) -> Result<Vec<u8>> {
        match &self.transport {
            DnsTransport::Udp(resolvers) => {
                if resolvers.is_empty() {
                    bail!("no UDP DNS resolvers configured");
                }
                let idx = if pin_preferred {
                    self.pick_preferred_idx(resolvers.len())
                } else {
                    self.pick_healthy_rr_idx(resolvers.len())
                };
                let addr = resolvers[idx];
                let res = self.exchange_udp(addr, query, tx_id, timeout).await;
                match &res {
                    Ok(_) => self.mark_success(idx),
                    Err(e) => {
                        let w = if e.to_string().contains("rcode=3") { 1 } else { 2 };
                        self.mark_failure(idx, w);
                    }
                }
                res
            }
            DnsTransport::Tcp(resolvers) => {
                if resolvers.is_empty() {
                    bail!("no TCP DNS resolvers configured");
                }
                let idx = if pin_preferred {
                    self.pick_preferred_idx(resolvers.len())
                } else {
                    self.pick_healthy_rr_idx(resolvers.len())
                };
                let addr = resolvers[idx];
                let res = self.exchange_tcp(addr, query, tx_id, timeout).await;
                match &res {
                    Ok(_) => self.mark_success(idx),
                    Err(e) => {
                        let w = if e.to_string().contains("rcode=3") { 1 } else { 2 };
                        self.mark_failure(idx, w);
                    }
                }
                res
            }
            DnsTransport::Dot { addr, sni } => {
                self.exchange_dot(*addr, sni, query, tx_id, timeout).await
            }
            DnsTransport::Doh {
                host,
                port,
                path,
                resolved,
                ..
            } => {
                self.exchange_doh(*resolved, host, *port, path, query, tx_id, timeout)
                    .await
            }
        }
    }

    async fn exchange_udp(
        &self,
        resolver: SocketAddr,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let sock: UdpSocket = bind_udp(resolver.is_ipv6(), self.bind_iface.as_deref())
            .await
            .with_context(|| format!("binding UDP socket for DNS resolver {resolver}"))?;
        sock.connect(resolver).await?;
        sock.send(query).await?;

        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("UDP DNS query to {resolver} timed out"))??;
        parse_dns_txt_response(&buf[..n], Some(tx_id))
    }

    async fn exchange_tcp(
        &self,
        addr: SocketAddr,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            let mut tcp = dial_tcp(addr, self.bind_iface.as_deref())
                .await
                .with_context(|| format!("dialing TCP DNS resolver {addr}"))?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(query);
            tcp.write_all(&framed).await?;
            tcp.flush().await?;
            let mut lb = [0u8; 2];
            tcp.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if rlen > 8192 {
                bail!("TCP DNS response too large ({rlen}B)");
            }
            let mut resp = vec![0u8; rlen];
            tcp.read_exact(&mut resp).await?;
            parse_dns_txt_response(&resp, Some(tx_id))
        })
        .await
        .map_err(|_| anyhow!("TCP DNS query to {addr} timed out"))?
    }

    async fn exchange_dot(
        &self,
        addr: SocketAddr,
        sni: &str,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            let tcp = dial_tcp(addr, self.bind_iface.as_deref()).await?;
            let mut tls = wrap_tls(Box::new(tcp), sni, &[], false).await?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(query);
            tls.write_all(&framed).await?;
            tls.flush().await?;
            let mut lb = [0u8; 2];
            tls.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if rlen > 8192 {
                bail!("DoT response too large ({rlen}B)");
            }
            let mut resp = vec![0u8; rlen];
            tls.read_exact(&mut resp).await?;
            parse_dns_txt_response(&resp, Some(tx_id))
        })
        .await
        .map_err(|_| anyhow!("DoT query to {addr} timed out"))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_doh(
        &self,
        addr: SocketAddr,
        host: &str,
        port: u16,
        path: &str,
        query: &[u8],
        tx_id: u16,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            let tcp = dial_tcp(addr, self.bind_iface.as_deref()).await?;
            let alpn = vec!["http/1.1".to_string()];
            let mut tls = wrap_tls(Box::new(tcp), host, &alpn, false).await?;
            let host_hdr = if port == 443 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            let req_head = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 Content-Type: application/dns-message\r\n\
                 Accept: application/dns-message\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                query.len()
            );
            tls.write_all(req_head.as_bytes()).await?;
            tls.write_all(query).await?;
            tls.flush().await?;

            let mut raw = Vec::with_capacity(2048);
            tls.read_to_end(&mut raw).await?;
            let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                bail!("malformed DoH HTTP response");
            };
            let head_str = std::str::from_utf8(&raw[..pos]).unwrap_or("");
            if !head_str.starts_with("HTTP/1.1 200") && !head_str.starts_with("HTTP/1.0 200") {
                let first = head_str.lines().next().unwrap_or("unknown");
                bail!("DoH HTTP error: {first}");
            }
            let body = &raw[pos + 4..];
            parse_dns_txt_response(body, Some(tx_id))
        })
        .await
        .map_err(|_| anyhow!("DoH query to {host} timed out"))?
    }
}

/// Strip SlipNet's optional trailing `:0` / `:1` authoritative flag from a resolver string
/// (`208.67.222.222:53:0` -> `208.67.222.222:53`, `[2606:4700::1111]:53:1` -> `[2606:4700::1111]:53`).
fn strip_resolver_auth_flag(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_suffix(":0").or_else(|| s.strip_suffix(":1")) {
        if rest.starts_with('[') {
            if rest.contains("]:") {
                return rest;
            }
        } else if rest.matches(':').count() == 1 {
            return rest;
        }
    }
    s
}

/// Resolve a list of resolver strings (`"8.8.8.8"`, `"1.1.1.1:53"`, `"tcp://1.1.1.1:53"`,
/// `"tls://dns.google:853"`, `"https://dns.google/dns-query"`) into a `DnsTransport`
/// and populate `bypass_ips` so TUN mode never loops DNS tunnel queries.
pub async fn resolve_dns_transport(
    resolvers: &[String],
    doh: Option<&str>,
    dot: Option<&str>,
    bypass_ips: &mut Vec<IpAddr>,
) -> Result<DnsTransport> {
    if let Some(doh_url) = doh.filter(|s| !s.trim().is_empty()) {
        let u = Url::parse(doh_url.trim()).with_context(|| format!("invalid DoH URL '{doh_url}'"))?;
        let host = u
            .host_str()
            .ok_or_else(|| anyhow!("DoH URL missing host"))?
            .to_string();
        let port = u.port().unwrap_or(443);
        let path = if u.path().is_empty() {
            "/dns-query".to_string()
        } else {
            u.path().to_string()
        };
        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .with_context(|| format!("resolving DoH host {host}:{port}"))?
            .next()
            .ok_or_else(|| anyhow!("no IP for DoH host {host}"))?;
        if !bypass_ips.contains(&resolved.ip()) {
            bypass_ips.push(resolved.ip());
        }
        return Ok(DnsTransport::Doh {
            url: doh_url.to_string(),
            host,
            port,
            path,
            resolved,
        });
    }

    if let Some(dot_spec) = dot.filter(|s| !s.trim().is_empty()) {
        let clean = dot_spec
            .trim()
            .strip_prefix("tls://")
            .unwrap_or(dot_spec.trim());
        let (host, port) = if let Some((h, p)) = clean.rsplit_once(':') {
            (h.trim_matches(|c| c == '[' || c == ']'), p.parse::<u16>().unwrap_or(853))
        } else {
            (clean, 853)
        };
        let addr = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("resolving DoT host {host}:{port}"))?
            .next()
            .ok_or_else(|| anyhow!("no IP for DoT host {host}"))?;
        if !bypass_ips.contains(&addr.ip()) {
            bypass_ips.push(addr.ip());
        }
        return Ok(DnsTransport::Dot {
            addr,
            sni: host.to_string(),
        });
    }

    let mut addrs = Vec::new();
    let mut use_tcp = false;
    let list: Vec<String> = if resolvers.is_empty() {
        vec!["8.8.8.8:53".into(), "1.1.1.1:53".into()]
    } else {
        resolvers.to_vec()
    };

    for item in list {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("https://") {
            return Box::pin(resolve_dns_transport(&[], Some(t), None, bypass_ips)).await;
        }
        if t.starts_with("tls://") {
            return Box::pin(resolve_dns_transport(&[], None, Some(t), bypass_ips)).await;
        }
        let body = if let Some(rest) = t.strip_prefix("tcp://") {
            use_tcp = true;
            strip_resolver_auth_flag(rest)
        } else if let Some(rest) = t.strip_prefix("udp://") {
            strip_resolver_auth_flag(rest)
        } else {
            strip_resolver_auth_flag(t)
        };
        let sa = if let Ok(sa) = body.parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = body.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            let (h, p) = if let Some((h, ps)) = body.rsplit_once(':') {
                (
                    h.trim_matches(|c| c == '[' || c == ']'),
                    ps.parse::<u16>().unwrap_or(53),
                )
            } else {
                (body, 53)
            };
            tokio::net::lookup_host((h, p))
                .await
                .with_context(|| format!("resolving DNS resolver '{t}'"))?
                .next()
                .ok_or_else(|| anyhow!("no IP for DNS resolver '{t}'"))?
        };
        if !bypass_ips.contains(&sa.ip()) {
            bypass_ips.push(sa.ip());
        }
        addrs.push(sa);
    }

    if addrs.is_empty() {
        bail!("no valid DNS resolvers found");
    }
    if use_tcp {
        Ok(DnsTransport::Tcp(addrs))
    } else {
        Ok(DnsTransport::Udp(addrs))
    }
}

// ============================================================================
// 3. SOCKS5-over-Tunnel Handshake (RFC 1928 + optional RFC 1929 Auth)
// ============================================================================

/// Perform a SOCKS5 TCP CONNECT handshake inside an already-established DNS tunnel
/// stream (standard backend for `dnstt-server`, `SlipGate`, `dnstm`, and `Slipstream`).
pub async fn socks5_handshake(
    stream: &mut BoxStream,
    target: &TargetAddr,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let has_auth = username.map(|u| !u.is_empty()).unwrap_or(false);
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .context("reading remote SOCKS5 greeting through DNS tunnel")?;
    if greeting[0] != 0x05 {
        bail!("invalid remote SOCKS5 version {} (expected 5)", greeting[0]);
    }
    match greeting[1] {
        0x00 => {}
        0x02 => {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            stream.write_all(&auth).await?;
            stream.flush().await?;
            let mut aresp = [0u8; 2];
            stream.read_exact(&mut aresp).await?;
            if aresp[1] != 0x00 {
                bail!("remote SOCKS5 username/password authentication rejected");
            }
        }
        other => bail!("remote SOCKS5 rejected auth methods (code {other:#x})"),
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            if host.len() > 255 {
                bail!("target domain too long");
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut rep = [0u8; 4];
    stream
        .read_exact(&mut rep)
        .await
        .context("reading remote SOCKS5 CONNECT reply through DNS tunnel")?;
    if rep[1] != 0x00 {
        bail!("remote SOCKS5 CONNECT to {target} failed (reply code {})", rep[1]);
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// 4. Built-in Parallel DNS Resolver Scanner (Outage Survival Tool)
// ============================================================================

/// Curated default list of global & regional recursive DNS resolvers for outage scanning.
pub const DEFAULT_SCAN_RESOLVERS: &[&str] = &[
    // Global Public Resolvers
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "4.2.2.1",
    "4.2.2.2",
    "4.2.2.3",
    "4.2.2.4",
    "4.2.2.5",
    "4.2.2.6",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "76.76.10.0",
    "77.88.8.8",
    "77.88.8.1",
    // Common Regional / Iranian Domestic Recursive Resolvers (often reachable during blackouts)
    "178.22.122.100",
    "185.51.200.2",
    "10.202.10.202",
    "10.202.10.102",
    "10.202.10.10",
    "10.202.10.11",
    "78.157.42.100",
    "78.157.42.101",
    "185.55.226.26",
    "185.55.225.25",
    "217.218.127.127",
    "217.218.155.155",
    "217.219.129.1",
    "5.202.100.100",
    "5.202.100.101",
    "194.225.62.80",
    "185.231.182.126",
];

#[derive(Debug, Clone)]
pub struct ResolverScanResult {
    pub resolver: SocketAddr,
    pub rtt_ms: Option<u64>,
    pub rcode: Option<u8>,
    pub has_txt: bool,
    pub error: Option<String>,
}

/// Probe a list of UDP DNS resolvers in parallel with a real EDNS0 TXT query
/// against `tunnel_domain`, returning sorted working resolvers (fastest first).
pub async fn scan_resolvers(
    tunnel_domain: &str,
    resolvers: Vec<SocketAddr>,
    timeout: Duration,
) -> Vec<ResolverScanResult> {
    let mut handles = Vec::with_capacity(resolvers.len());
    for resolver in resolvers {
        let dom = tunnel_domain.to_string();
        handles.push(tokio::spawn(async move {
            let probe_payload = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xe4, 0xaa, 0xbb, 0xcc, 0xdd];
            let Ok((tx_id, query)) = build_dns_txt_query(&dom, &probe_payload, false) else {
                return ResolverScanResult {
                    resolver,
                    rtt_ms: None,
                    rcode: None,
                    has_txt: false,
                    error: Some("invalid tunnel domain".into()),
                };
            };
            let start = Instant::now();
            let sock = match UdpSocket::bind(if resolver.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await {
                Ok(s) => s,
                Err(e) => {
                    return ResolverScanResult {
                        resolver,
                        rtt_ms: None,
                        rcode: None,
                        has_txt: false,
                        error: Some(e.to_string()),
                    };
                }
            };
            if sock.connect(resolver).await.is_err() || sock.send(&query).await.is_err() {
                return ResolverScanResult {
                    resolver,
                    rtt_ms: None,
                    rcode: None,
                    has_txt: false,
                    error: Some("send failed".into()),
                };
            }
            let mut buf = [0u8; 4096];
            match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n >= 12 => {
                    let rtt = start.elapsed().as_millis() as u64;
                    let rcode = (u16::from_be_bytes([buf[2], buf[3]]) & 0x000F) as u8;
                    let txt = parse_dns_txt_response(&buf[..n], Some(tx_id)).ok();
                    let has_txt = txt.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
                    ResolverScanResult {
                        resolver,
                        rtt_ms: Some(rtt),
                        rcode: Some(rcode),
                        has_txt,
                        error: None,
                    }
                }
                Ok(Ok(_)) => ResolverScanResult {
                    resolver,
                    rtt_ms: None,
                    rcode: None,
                    has_txt: false,
                    error: Some("short reply".into()),
                },
                Ok(Err(e)) => ResolverScanResult {
                    resolver,
                    rtt_ms: None,
                    rcode: None,
                    has_txt: false,
                    error: Some(e.to_string()),
                },
                Err(_) => ResolverScanResult {
                    resolver,
                    rtt_ms: None,
                    rcode: None,
                    has_txt: false,
                    error: Some("timeout".into()),
                },
            }
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    results.sort_by_key(|r| {
        let rank = if r.has_txt {
            0u8
        } else if r.rcode == Some(0) {
            1
        } else if r.rtt_ms.is_some() {
            2
        } else {
            3
        };
        (rank, r.rtt_ms.unwrap_or(u64::MAX))
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_and_dns_query_roundtrip() {
        let payload = b"hello dnstt + slipstream!";
        let enc = base32_encode_lower_nopad(payload);
        assert_eq!(base32_decode_nopad(&enc).unwrap(), payload);

        let (tx_id, q) = build_dns_txt_query("t.example.com", payload, false).unwrap();
        assert_eq!(u16::from_be_bytes([q[0], q[1]]), tx_id);
        assert!(dns_name_capacity("t.example.com") >= 120);
    }

    #[test]
    fn parse_dns_txt_answer_concatenates_strings() {
        // Minimal DNS response: ID=0x1234, Flags=0x8180, QD=0, AN=1, NS=0, AR=0
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        // Answer: root name(0x00), TYPE=TXT(16), CLASS=IN(1), TTL=0, RDLEN=10, "hel"(3)+"lo!"(3) -> len 8
        pkt.extend_from_slice(&[0x00, 0x00, 16, 0x00, 1, 0, 0, 0, 0, 0, 8]);
        pkt.extend_from_slice(&[3, b'h', b'e', b'l', 3, b'l', b'o', b'!']);
        let parsed = parse_dns_txt_response(&pkt, Some(0x1234)).unwrap();
        assert_eq!(parsed, b"hello!");
    }

    #[test]
    fn exchanger_skips_unhealthy_resolvers_and_fails_over() {
        let addrs: Vec<SocketAddr> = vec![
            "198.51.100.1:53".parse().unwrap(),
            "198.51.100.2:53".parse().unwrap(),
            "198.51.100.3:53".parse().unwrap(),
        ];
        let ex = DnsExchanger::new(DnsTransport::Udp(addrs), None);
        assert_eq!(ex.pick_preferred_idx(3), 0);

        // Penalize resolver 0 -> preferred immediately fails over to resolver 1
        ex.mark_failure(0, 2);
        assert_eq!(ex.pick_preferred_idx(3), 1);

        // Healthy round-robin skips failed resolver 0 and rotates across 1 & 2
        let picked: Vec<usize> = (0..6).map(|_| ex.pick_healthy_rr_idx(3)).collect();
        assert!(picked.iter().all(|&i| i == 1 || i == 2));
        assert!(picked.contains(&1) && picked.contains(&2));
    }
}

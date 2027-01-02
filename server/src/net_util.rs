//! Networking primitives for `rcore-server`:
//! - `PrefixedStream<S>` for zero-copy single-port peeking & fallback replay
//! - `TargetAddr`, outbound dialing (`direct`, `block`, `socks5`), routing & private IP checks
//! - Protocol sniffer (TLS SNI, HTTP Host, BitTorrent)
//! - Metered + QoS-throttled + cancelable bidirectional TCP relay
//! - Pure-Rust minimal X.509 DER certificate generator (for REALITY & self-signed Ed25519 TLS)

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::limiter::ConnGuard;
use crate::model::{OutboundConfig, RoutingConfig};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

/// Wraps an inner async stream and replays `prefix` bytes before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn into_parts(self) -> (Vec<u8>, S) {
        (self.prefix[self.pos..].to_vec(), self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn host(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(h, _) => h.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Ip(sa) => sa.to_string(),
            Self::Domain(h, p) => format!("{h}:{p}"),
        }
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return cidr.trim().parse::<IpAddr>().ok() == Some(ip);
    };
    let Ok(net) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if let Some(sub) = p.strip_prefix("keyword:") {
        return h.contains(sub);
    }
    if let Some(exact) = p.strip_prefix("full:") {
        return h == exact;
    }
    h == p || h.ends_with(&format!(".{p}"))
}

/// Sniff TLS SNI, HTTP Host, or BitTorrent protocol from the initial payload bytes.
pub struct SniffResult {
    pub domain: Option<String>,
    pub is_bittorrent: bool,
}

pub fn sniff_payload(data: &[u8]) -> SniffResult {
    // BitTorrent handshake: `\x13BitTorrent protocol`
    if data.len() >= 20 && data[0] == 19 && &data[1..20] == b"BitTorrent protocol" {
        return SniffResult {
            domain: None,
            is_bittorrent: true,
        };
    }
    // TLS ClientHello SNI
    if let Some(sni) = extract_tls_sni_from_record(data) {
        return SniffResult {
            domain: Some(sni),
            is_bittorrent: false,
        };
    }
    // Plain HTTP Host header
    if data.len() >= 16 {
        let prefixes = [
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
        ];
        if prefixes.iter().any(|p| data.starts_with(p.as_bytes())) {
            if let Ok(text) = std::str::from_utf8(data) {
                for line in text.lines().skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("host") {
                            let host = v.trim().split(':').next().unwrap_or("").to_string();
                            if !host.is_empty() {
                                return SniffResult {
                                    domain: Some(host),
                                    is_bittorrent: false,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
    SniffResult {
        domain: None,
        is_bittorrent: false,
    }
}

/// Extract SNI hostname from a raw TLS ClientHello record (`16 03 ..`).
pub fn extract_tls_sni_from_record(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + rec_len).min(buf.len());
    extract_tls_sni_from_handshake(&buf[5..end])
}

pub fn extract_tls_sni_from_handshake(hs: &[u8]) -> Option<String> {
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != 0x01 {
        return None;
    }
    let mut p = 4 + 2 + 32;
    let sid_len = *hs.get(p)? as usize;
    p += 1 + sid_len;
    if p + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2 + cs_len;
    if p >= hs.len() {
        return None;
    }
    let comp_len = hs[p] as usize;
    p += 1 + comp_len;
    if p + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(hs.len());
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let elen = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let list = &hs[p..p + elen];
            let name_type = list[2];
            let name_len = u16::from_be_bytes([list[3], list[4]]) as usize;
            if name_type == 0x00 && 5 + name_len <= list.len() {
                return std::str::from_utf8(&list[5..5 + name_len])
                    .ok()
                    .map(|s| s.to_string());
            }
        }
        p += elen;
    }
    None
}

/// Evaluate routing rules and dial the target via the selected outbound.
pub async fn dial_target(
    target: &TargetAddr,
    sniffed_domain: Option<&str>,
    is_bittorrent: bool,
    routing: &RoutingConfig,
    outbounds: &[OutboundConfig],
    user_outbound_tag: &str,
) -> Result<TcpStream> {
    if routing.block_bittorrent && is_bittorrent {
        bail!("blocked BitTorrent traffic by routing policy");
    }

    let check_domain = sniffed_domain
        .map(|s| s.to_string())
        .or_else(|| match target {
            TargetAddr::Domain(d, _) => Some(d.clone()),
            TargetAddr::Ip(_) => None,
        });

    if let Some(ref dom) = check_domain {
        if routing.blocked_domains.iter().any(|p| domain_matches(dom, p)) {
            bail!("blocked domain '{dom}' by routing policy");
        }
    }

    // Resolve outbound choice
    let use_direct_override = check_domain
        .as_deref()
        .map(|d| routing.direct_domains.iter().any(|p| domain_matches(d, p)))
        .unwrap_or(false);

    let outbound = if use_direct_override {
        None
    } else {
        outbounds.iter().find(|o| o.tag == user_outbound_tag)
    };

    if let Some(ob) = outbound {
        match ob.kind.as_str() {
            "block" => bail!("connection blocked by user outbound '{}'", ob.tag),
            "socks5" => {
                return dial_via_socks5(ob, target).await;
            }
            _ => {} // direct
        }
    }

    // Direct TCP dial with private-IP & CIDR guard
    let addrs: Vec<SocketAddr> = match target {
        TargetAddr::Ip(sa) => vec![*sa],
        TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
            .await
            .with_context(|| format!("DNS lookup failed for {host}:{port}"))?
            .collect(),
    };

    if addrs.is_empty() {
        bail!("no resolved addresses for {}", target.display());
    }

    let mut last_err = None;
    for sa in addrs {
        if routing.block_private_ip && is_private_ip(sa.ip()) {
            bail!("blocked private/loopback IP target {}", sa.ip());
        }
        if routing.blocked_cidrs.iter().any(|c| ip_in_cidr(sa.ip(), c)) {
            bail!("blocked CIDR target {}", sa.ip());
        }
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(anyhow!("connect {sa}: {e}")),
            Err(_) => last_err = Some(anyhow!("connect {sa} timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to connect to {}", target.display())))
}

async fn dial_via_socks5(ob: &OutboundConfig, target: &TargetAddr) -> Result<TcpStream> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((ob.address.as_str(), ob.port)),
    )
    .await
    .context("SOCKS5 outbound connect timeout")??;
    let _ = s.set_nodelay(true);

    let has_auth = !ob.username.is_empty();
    if has_auth {
        s.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("invalid SOCKS5 outbound greeting");
    }
    if resp[1] == 0x02 {
        let mut auth = Vec::new();
        auth.push(0x01);
        auth.push(ob.username.len() as u8);
        auth.extend_from_slice(ob.username.as_bytes());
        auth.push(ob.password.len() as u8);
        auth.extend_from_slice(ob.password.as_bytes());
        s.write_all(&auth).await?;
        let mut aresp = [0u8; 2];
        s.read_exact(&mut aresp).await?;
        if aresp[1] != 0x00 {
            bail!("SOCKS5 outbound authentication rejected");
        }
    } else if resp[1] != 0x00 {
        bail!("SOCKS5 outbound rejected auth method {}", resp[1]);
    }

    let mut req = vec![0x05, 0x01, 0x00];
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
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    s.write_all(&req).await?;

    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        bail!("SOCKS5 outbound CONNECT failed (code {})", rep[1]);
    }
    match rep[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).await?;
        }
        _ => {}
    }
    Ok(s)
}

/// Metered, QoS-throttled, cancelable bidirectional TCP relay.
pub async fn relay_bidirectional<A, B>(client: A, remote: B, guard: &ConnGuard)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut rr, mut rw) = tokio::io::split(remote);

    let mut cancel_up = guard.cancel_rx.clone();
    let mut cancel_dn = guard.cancel_rx.clone();

    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_up.changed() => {
                    if *cancel_up.borrow() { break; }
                    continue;
                }
                res = cr.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            guard.throttle(n).await;
            if rw.write_all(&buf[..n]).await.is_err() {
                break;
            }
            guard.record_up(n as u64);
        }
        let _ = rw.shutdown().await;
    };

    let dn = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_dn.changed() => {
                    if *cancel_dn.borrow() { break; }
                    continue;
                }
                res = rr.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            guard.throttle(n).await;
            if cw.write_all(&buf[..n]).await.is_err() {
                break;
            }
            guard.record_down(n as u64);
        }
        let _ = cw.shutdown().await;
    };

    tokio::join!(up, dn);
}

// ============================================================================
// Pure-Rust minimal X.509 DER Certificate & PKCS#8 Ed25519 Key Builder
// ============================================================================

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 6);
    out.push(tag);
    if val.len() < 128 {
        out.push(val.len() as u8);
    } else if val.len() < 256 {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(item: Vec<u8>) -> Vec<u8> {
    der_tlv(0x31, &item)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(0x00);
    v.extend_from_slice(bytes);
    der_tlv(0x03, &v)
}

fn der_cn(cn: &str) -> Vec<u8> {
    // Name ::= SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String(cn) } } }
    let atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(atv)])
}

/// Build an X.509 v3 DER certificate with an Ed25519 public key and a caller-supplied
/// 64-byte signature (either `HMAC-SHA512(auth_key, ed25519_pub)` for REALITY, or a
/// real Ed25519 signature over `tbsCertificate` for self-signed TLS).
pub fn build_ed25519_x509_with_sig(
    cn: &str,
    ed25519_pub: &[u8; 32],
    custom_sig: Option<[u8; 64]>,
    signing_key: Option<&SigningKey>,
) -> Vec<u8> {
    // Ed25519 AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 }
    let ed25519_alg = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);

    // [0] EXPLICIT INTEGER v3 (2)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    // Serial number (positive 8 bytes)
    let serial = der_tlv(0x02, &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    let name = der_cn(if cn.is_empty() { "localhost" } else { cn });
    // Validity: 2024-01-01 to 2035-01-01 (UTCTime)
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    // SubjectPublicKeyInfo: SEQUENCE { ed25519_alg, BIT STRING(pub) }
    let spki = der_seq(&[ed25519_alg.clone(), der_bit_string(ed25519_pub)]);

    // SubjectAltName extension so TLS clients accept both DNS names (0x82) and IP literals (0x87).
    let effective_cn = if cn.is_empty() { "localhost" } else { cn };
    let mut san_body = Vec::new();
    match effective_cn.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => san_body.extend_from_slice(&der_tlv(0x87, &v4.octets())),
        Ok(IpAddr::V6(v6)) => san_body.extend_from_slice(&der_tlv(0x87, &v6.octets())),
        Err(_) => san_body.extend_from_slice(&der_tlv(0x82, effective_cn.as_bytes())),
    }
    let san_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]), // subjectAltName
        der_tlv(0x04, &der_tlv(0x30, &san_body)),
    ]);
    let exts = der_tlv(0xa3, &der_seq(&[san_ext]));

    let tbs = der_seq(&[
        version,
        serial,
        ed25519_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        exts,
    ]);

    let sig_bytes: [u8; 64] = if let Some(s) = custom_sig {
        s
    } else if let Some(sk) = signing_key {
        sk.sign(&tbs).to_bytes()
    } else {
        [0u8; 64]
    };

    der_seq(&[tbs, ed25519_alg, der_bit_string(&sig_bytes)])
}

/// Generate a fresh self-signed Ed25519 certificate DER + PKCS#8 private key DER
/// for `rustls` server configs (zero external certs or `rcgen` needed).
pub fn generate_self_signed_ed25519(cn: &str) -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let cert_der = build_ed25519_x509_with_sig(cn, vk.as_bytes(), None, Some(&sk));

    // RFC 8410 PKCS#8 v1 Ed25519 private key DER (always 48 bytes):
    // 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed>
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(&seed);
    (cert_der, pkcs8)
}

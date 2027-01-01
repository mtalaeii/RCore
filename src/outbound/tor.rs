//! 100% pure-Rust Tor + WebTunnel bridge outbound powered by Arti (`arti-client`)
//! with a custom `tor-rtcompat` `NetStreamProvider` that natively speaks the Tor
//! WebTunnel pluggable transport (TLS + HTTP/1.1 `Upgrade: websocket` carrying raw
//! Tor OR bytes) with zero external `tor` / `lyrebird` / `obfs4proxy` binaries.
//!
//! Supports:
//! - SlipNet `snowflake` (Tor) profiles carrying `webtunnel` bridge lines
//! - Direct Tor bridge lines (`ip:port <40-hex-fingerprint>`)
//! - Direct public Tor network (when `bridges` is empty)
//! - Full TUN anti-loop interface pinning (`SO_BINDTODEVICE` / `IP_UNICAST_IF`) & `bypass_ips`

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, TorClientConfigBuilder};
use arti_client::TorClient;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use futures_util::io::{AsyncRead as FuturesAsyncRead, AsyncWrite as FuturesAsyncWrite};
use futures_util::stream::Stream as FuturesStream;
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;
use tokio_rustls::TlsConnector;
use tor_rtcompat::tls::RustlsProvider;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, StreamOps, TcpConnectOptions,
    TcpListenOptions,
};
use url::Url;

use crate::common::{dial_tcp, BoxPacketConn, BoxStream, TargetAddr};
use crate::outbound::Outbound;
use crate::transport::tls::build_rustls_client_config;
use crate::{log_debug, log_info, log_warn};

const WEBTUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HTTP_HEADER_BYTES: usize = 8192;

/// Resolved WebTunnel HTTPS endpoint backing a synthetic Tor bridge address.
#[derive(Debug, Clone)]
pub struct WebTunnelEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub sni: String,
    pub resolved: Vec<SocketAddr>,
}

/// Parsed Tor bridge entry ready for Arti + `WebTunnelNetProvider`.
#[derive(Debug, Clone)]
pub struct ParsedTorBridge {
    /// Synthetic (for WebTunnel) or real (for direct Tor bridge) `SocketAddr`.
    pub addr: SocketAddr,
    /// 40-char uppercase hex RSA relay fingerprint.
    pub fingerprint: String,
    /// `Some(...)` for WebTunnel bridges; `None` for direct Tor bridges.
    pub webtunnel: Option<WebTunnelEndpoint>,
}

fn parse_rsa_fingerprint(tok: &str) -> Option<String> {
    let clean = tok.trim().trim_start_matches('$');
    if clean.len() == 40 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean.to_ascii_uppercase())
    } else {
        None
    }
}

/// Parse a single Tor bridge line:
/// - `webtunnel [2001:db8:...]:443 <40-hex-fp> url=https://host[:port]/path [servername=sni] [ver=...]`
/// - `[Bridge] <ip>:<port> <40-hex-fp>` (direct Tor bridge)
pub fn parse_tor_bridge_line(line: &str, fallback_idx: u16) -> Result<Option<ParsedTorBridge>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let mut toks: Vec<&str> = trimmed.split_whitespace().collect();
    if toks
        .first()
        .map(|t| t.eq_ignore_ascii_case("bridge"))
        .unwrap_or(false)
    {
        toks.remove(0);
    }
    if toks.is_empty() {
        return Ok(None);
    }

    let first_lower = toks[0].to_ascii_lowercase();
    if first_lower == "webtunnel" {
        if toks.len() < 4 {
            bail!("incomplete webtunnel bridge line: '{trimmed}'");
        }
        let synthetic_addr = toks[1]
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| {
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x7263, 0, 0, 0, 0, fallback_idx.max(1))),
                    443,
                )
            });
        let fingerprint = parse_rsa_fingerprint(toks[2])
            .ok_or_else(|| anyhow!("invalid 40-hex RSA fingerprint '{}' in webtunnel bridge line", toks[2]))?;

        let mut url_str: Option<String> = None;
        let mut servername: Option<String> = None;
        for kv in &toks[3..] {
            if let Some((k, v)) = kv.split_once('=') {
                match k.to_ascii_lowercase().as_str() {
                    "url" => url_str = Some(v.to_string()),
                    "servername" | "sni" => {
                        if !v.is_empty() {
                            servername = Some(v.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        let raw_url = url_str.ok_or_else(|| anyhow!("webtunnel bridge line missing `url=https://...`"))?;
        let parsed_url = Url::parse(&raw_url).with_context(|| format!("invalid webtunnel URL '{raw_url}'"))?;
        let host = parsed_url
            .host_str()
            .ok_or_else(|| anyhow!("webtunnel URL missing host: '{raw_url}'"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = parsed_url.port_or_known_default().unwrap_or(443);
        let mut path = parsed_url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed_url.query() {
            path.push('?');
            path.push_str(q);
        }
        let sni = servername.unwrap_or_else(|| host.clone());

        return Ok(Some(ParsedTorBridge {
            addr: synthetic_addr,
            fingerprint,
            webtunnel: Some(WebTunnelEndpoint {
                host,
                port,
                path,
                sni,
                resolved: Vec::new(),
            }),
        }));
    }

    // Direct bridge line: `<ip>:<port> <40-hex-fp>`
    if let Ok(addr) = toks[0].parse::<SocketAddr>() {
        if let Some(fp) = toks.get(1).and_then(|t| parse_rsa_fingerprint(t)) {
            return Ok(Some(ParsedTorBridge {
                addr,
                fingerprint: fp,
                webtunnel: None,
            }));
        }
    }

    // Unsupported pluggable transport (e.g., obfs4, meek_lite, snowflake-webrtc)
    bail!(
        "unsupported Tor pluggable transport '{}' (pure-Rust rcore supports `webtunnel` and direct Tor bridges)",
        toks[0]
    );
}

// ============================================================================
// Pure-Rust WebTunnel HTTP/1.1 Upgrade Stream + Arti NetStreamProvider
// ============================================================================

/// Perform the Tor WebTunnel HTTP/1.1 `Upgrade: websocket` handshake on an
/// established TLS stream without over-reading past `\r\n\r\n`.
pub async fn perform_webtunnel_upgrade<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    path: &str,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = BASE64_STD.encode(key_raw);

    let host_hdr = if port == 443 {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read HTTP response headers byte-by-byte so we never consume Tor OR TLS bytes
    // that immediately follow `\r\n\r\n`.
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .context("reading WebTunnel HTTP/1.1 Upgrade response")?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() >= MAX_HTTP_HEADER_BYTES {
            bail!("WebTunnel HTTP response header exceeded {MAX_HTTP_HEADER_BYTES} bytes");
        }
    }

    let head_str = std::str::from_utf8(&head).unwrap_or("");
    let status_line = head_str.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
        bail!("WebTunnel bridge rejected upgrade: '{status_line}'");
    }
    Ok(())
}

enum WebTunnelInner {
    Direct(tokio::net::TcpStream),
    Tls(tokio_rustls::client::TlsStream<tokio::net::TcpStream>),
}

/// Async stream returned by `WebTunnelNetProvider` implementing `futures::io::{AsyncRead, AsyncWrite}`
/// and `tor_rtcompat::StreamOps` (`Send + Sync + Unpin + 'static`).
pub struct WebTunnelStream {
    inner: WebTunnelInner,
}

impl StreamOps for WebTunnelStream {}

impl FuturesAsyncRead for WebTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut rbuf = tokio::io::ReadBuf::new(buf);
        let res = match &mut self.inner {
            WebTunnelInner::Direct(s) => tokio::io::AsyncRead::poll_read(Pin::new(s), cx, &mut rbuf),
            WebTunnelInner::Tls(s) => tokio::io::AsyncRead::poll_read(Pin::new(s), cx, &mut rbuf),
        };
        res.map_ok(|()| rbuf.filled().len())
    }
}

impl FuturesAsyncWrite for WebTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            WebTunnelInner::Direct(s) => tokio::io::AsyncWrite::poll_write(Pin::new(s), cx, buf),
            WebTunnelInner::Tls(s) => tokio::io::AsyncWrite::poll_write(Pin::new(s), cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            WebTunnelInner::Direct(s) => tokio::io::AsyncWrite::poll_flush(Pin::new(s), cx),
            WebTunnelInner::Tls(s) => tokio::io::AsyncWrite::poll_flush(Pin::new(s), cx),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            WebTunnelInner::Direct(s) => tokio::io::AsyncWrite::poll_shutdown(Pin::new(s), cx),
            WebTunnelInner::Tls(s) => tokio::io::AsyncWrite::poll_shutdown(Pin::new(s), cx),
        }
    }
}

pub struct EmptyIncoming;

impl FuturesStream for EmptyIncoming {
    type Item = io::Result<(WebTunnelStream, SocketAddr)>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(None)
    }
}

pub struct UnsupportedListener;

impl NetStreamListener<SocketAddr> for UnsupportedListener {
    type Stream = WebTunnelStream;
    type Incoming = EmptyIncoming;

    fn incoming(self) -> Self::Incoming {
        EmptyIncoming
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WebTunnelNetProvider does not support TCP listen",
        ))
    }
}

#[derive(Clone)]
struct WebTunnelNetProvider {
    webtunnels: Arc<HashMap<SocketAddr, WebTunnelEndpoint>>,
    bind_iface: Option<String>,
    tls_config: Arc<rustls::ClientConfig>,
}

#[async_trait]
impl NetStreamProvider<SocketAddr> for WebTunnelNetProvider {
    type Stream = WebTunnelStream;
    type Listener = UnsupportedListener;
    type ConnectOptions = TcpConnectOptions;
    type ListenOptions = TcpListenOptions;

    async fn connect(
        &self,
        addr: &SocketAddr,
        _options: &Self::ConnectOptions,
    ) -> io::Result<Self::Stream> {
        if let Some(ep) = self.webtunnels.get(addr) {
            let fut = async {
                let mut candidates = ep.resolved.clone();
                if candidates.is_empty() {
                    if let Ok(iter) = tokio::net::lookup_host((ep.host.as_str(), ep.port)).await {
                        candidates.extend(iter);
                    }
                }
                if candidates.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("WebTunnel host {}:{} resolved to no IP addresses", ep.host, ep.port),
                    ));
                }

                let mut last_err: Option<io::Error> = None;
                let mut tcp_opt = None;
                for cand in candidates {
                    match dial_tcp(cand, self.bind_iface.as_deref()).await {
                        Ok(s) => {
                            let _ = s.set_nodelay(true);
                            tcp_opt = Some(s);
                            break;
                        }
                        Err(e) => {
                            last_err = Some(io::Error::other(e));
                        }
                    }
                }
                let tcp = tcp_opt.ok_or_else(|| {
                    last_err.unwrap_or_else(|| io::Error::other("WebTunnel TCP dial failed"))
                })?;

                let server_name = ServerName::try_from(ep.sni.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid WebTunnel SNI '{}': {e}", ep.sni)))?;
                let connector = TlsConnector::from(Arc::clone(&self.tls_config));
                let mut tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| io::Error::other(format!("WebTunnel TLS handshake to {} failed: {e}", ep.sni)))?;

                perform_webtunnel_upgrade(&mut tls, &ep.host, ep.port, &ep.path)
                    .await
                    .map_err(io::Error::other)?;

                log_debug!(
                    "tor",
                    "WebTunnel upgraded https://{}:{}{} (SNI={})",
                    ep.host,
                    ep.port,
                    ep.path,
                    ep.sni
                );
                Ok(WebTunnelStream {
                    inner: WebTunnelInner::Tls(tls),
                })
            };

            return tokio::time::timeout(WEBTUNNEL_CONNECT_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("WebTunnel connect to {}:{} timed out", ep.host, ep.port),
                    )
                })?;
        }

        // Direct Tor guard / direct bridge TCP connection (TUN-pinned)
        let tcp = dial_tcp(*addr, self.bind_iface.as_deref())
            .await
            .map_err(io::Error::other)?;
        let _ = tcp.set_nodelay(true);
        Ok(WebTunnelStream {
            inner: WebTunnelInner::Direct(tcp),
        })
    }

    async fn listen(
        &self,
        _addr: &SocketAddr,
        _options: &Self::ListenOptions,
    ) -> io::Result<Self::Listener> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WebTunnelNetProvider does not support TCP listen",
        ))
    }
}

type WebTunnelRuntime = CompoundRuntime<
    TokioRustlsRuntime,
    TokioRustlsRuntime,
    TokioRustlsRuntime,
    WebTunnelNetProvider,
    TokioRustlsRuntime,
    RustlsProvider,
    TokioRustlsRuntime,
>;

// ============================================================================
// Pure-Rust Tor Outbound
// ============================================================================

pub struct TorOutbound {
    tag: String,
    bridges: Vec<ParsedTorBridge>,
    bind_iface: Option<String>,
    client: OnceCell<Arc<TorClient<WebTunnelRuntime>>>,
}

impl TorOutbound {
    /// Parse Tor/WebTunnel bridge lines, pre-resolve WebTunnel HTTPS endpoints
    /// and populate `bypass_ips` so TUN mode never loops Tor bridge traffic.
    pub async fn new(
        tag: String,
        raw_bridges: &[String],
        bind_iface: Option<String>,
        bypass_ips: &mut Vec<IpAddr>,
    ) -> Result<Self> {
        let mut parsed_bridges: Vec<ParsedTorBridge> = Vec::new();
        let mut used_addrs: HashMap<SocketAddr, ()> = HashMap::new();
        let mut parse_errors: Vec<String> = Vec::new();

        for (idx, line) in raw_bridges.iter().enumerate() {
            match parse_tor_bridge_line(line, (idx as u16).saturating_add(1)) {
                Ok(Some(mut b)) => {
                    // Ensure every WebTunnel bridge has a unique synthetic SocketAddr key
                    if b.webtunnel.is_some() && used_addrs.contains_key(&b.addr) {
                        let mut slot = (idx as u16).saturating_add(1);
                        loop {
                            let cand = SocketAddr::new(
                                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x7263, 0, 0, 0, 0, slot)),
                                443,
                            );
                            if !used_addrs.contains_key(&cand) {
                                b.addr = cand;
                                break;
                            }
                            slot = slot.wrapping_add(1);
                        }
                    }
                    used_addrs.insert(b.addr, ());

                    if let Some(ref mut wt) = b.webtunnel {
                        match tokio::net::lookup_host((wt.host.as_str(), wt.port)).await {
                            Ok(addrs) => {
                                for sa in addrs {
                                    if !bypass_ips.contains(&sa.ip()) {
                                        bypass_ips.push(sa.ip());
                                    }
                                    wt.resolved.push(sa);
                                }
                            }
                            Err(e) => {
                                log_warn!(
                                    "tor",
                                    "[{}] failed to pre-resolve WebTunnel bridge {}:{} ({e}); will retry on connect",
                                    tag,
                                    wt.host,
                                    wt.port
                                );
                            }
                        }
                    } else if !bypass_ips.contains(&b.addr.ip()) {
                        bypass_ips.push(b.addr.ip());
                    }

                    parsed_bridges.push(b);
                }
                Ok(None) => {}
                Err(e) => {
                    parse_errors.push(e.to_string());
                }
            }
        }

        if !raw_bridges.is_empty() && parsed_bridges.is_empty() {
            bail!(
                "Tor outbound '{tag}': no usable bridge lines ({})",
                parse_errors.join("; ")
            );
        }
        if !parse_errors.is_empty() {
            log_warn!(
                "tor",
                "[{}] skipped {} unsupported bridge line(s): {}",
                tag,
                parse_errors.len(),
                parse_errors.join("; ")
            );
        }

        log_info!(
            "tor",
            "[{}] configured pure-Rust Arti Tor outbound ({} bridge(s))",
            tag,
            parsed_bridges.len()
        );

        Ok(Self {
            tag,
            bridges: parsed_bridges,
            bind_iface,
            client: OnceCell::new(),
        })
    }

    fn cache_dirs(&self) -> (PathBuf, PathBuf) {
        let mut h = Sha256::new();
        h.update(b"rcore-arti-v1:");
        for b in &self.bridges {
            h.update(b.fingerprint.as_bytes());
            if let Some(ref wt) = b.webtunnel {
                h.update(wt.host.as_bytes());
                h.update(wt.path.as_bytes());
            }
        }
        let digest = hex::encode(&h.finalize()[..8]);
        let base = std::env::temp_dir().join("rcore-arti").join(digest);
        (base.join("state"), base.join("cache"))
    }

    async fn bootstrap_client(&self) -> Result<Arc<TorClient<WebTunnelRuntime>>> {
        // Ensure rustls has its default ring CryptoProvider installed for `RustlsProvider::default()`
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (state_dir, cache_dir) = self.cache_dirs();
        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::create_dir_all(&cache_dir);

        let mut webtunnels = HashMap::new();
        for b in &self.bridges {
            if let Some(ref wt) = b.webtunnel {
                webtunnels.insert(b.addr, wt.clone());
            }
        }

        let tls_config = Arc::new(build_rustls_client_config(&["http/1.1".to_string()], false)?);
        let provider = WebTunnelNetProvider {
            webtunnels: Arc::new(webtunnels),
            bind_iface: self.bind_iface.clone(),
            tls_config,
        };

        let base = TokioRustlsRuntime::current()
            .context("creating Arti TokioRustlsRuntime from current Tokio runtime")?;
        let runtime = CompoundRuntime::new(
            base.clone(),
            base.clone(),
            base.clone(),
            provider,
            base.clone(),
            RustlsProvider::default(),
            base,
        );

        let mut cfg_builder = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir);
        cfg_builder
            .storage()
            .permissions()
            .dangerously_trust_everyone();

        if !self.bridges.is_empty() {
            cfg_builder.bridges().enabled(BoolOrAuto::Explicit(true));
            for b in &self.bridges {
                let direct_line = format!("{} {}", b.addr, b.fingerprint);
                let bridge_cfg: BridgeConfigBuilder = direct_line
                    .parse()
                    .map_err(|e| anyhow!("invalid Arti bridge entry '{direct_line}': {e}"))?;
                cfg_builder.bridges().bridges().push(bridge_cfg);
            }
        }

        let cfg = cfg_builder
            .build()
            .map_err(|e| anyhow!("building Arti TorClientConfig failed: {e}"))?;

        log_info!(
            "tor",
            "[{}] bootstrapping pure-Rust Tor circuits ({} bridge(s))...",
            self.tag,
            self.bridges.len()
        );
        let client = TorClient::with_runtime(runtime)
            .config(cfg)
            .create_bootstrapped()
            .await
            .map_err(|e| anyhow!("Tor bootstrap failed: {e}"))?;
        log_info!("tor", "[{}] Tor circuits bootstrapped and ready!", self.tag);
        Ok(client)
    }
}

#[async_trait]
impl Outbound for TorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let client = self
            .client
            .get_or_try_init(|| self.bootstrap_client())
            .await?;

        let (host, port) = match target {
            TargetAddr::Domain(h, p) => (h.clone(), *p),
            TargetAddr::Ip(sa) => (sa.ip().to_string(), sa.port()),
        };

        let stream = client
            .connect((host.as_str(), port))
            .await
            .map_err(|e| anyhow!("Tor stream connect to {host}:{port} failed: {e}"))?;

        Ok(Box::new(stream))
    }

    async fn connect_udp(&self, _target: &TargetAddr) -> Result<BoxPacketConn> {
        bail!("Tor / WebTunnel outbound supports TCP only (raw UDP is not carried by Tor)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_webtunnel_and_direct_bridge_lines() {
        let wt_line = "webtunnel [2001:db8:1234::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example.com/secret-path ver=0.0.5";
        let parsed = parse_tor_bridge_line(wt_line, 1).unwrap().unwrap();
        assert_eq!(parsed.fingerprint, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let wt = parsed.webtunnel.unwrap();
        assert_eq!(wt.host, "bridge.example.com");
        assert_eq!(wt.port, 443);
        assert_eq!(wt.path, "/secret-path");
        assert_eq!(wt.sni, "bridge.example.com");

        let direct_line = "Bridge 198.51.100.20:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let parsed2 = parse_tor_bridge_line(direct_line, 2).unwrap().unwrap();
        assert_eq!(parsed2.addr, "198.51.100.20:9001".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed2.fingerprint, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
        assert!(parsed2.webtunnel.is_none());
    }

    #[tokio::test]
    async fn webtunnel_http_upgrade_does_not_overread_tor_payload() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            let mut req = vec![0u8; 512];
            let n = server.read(&mut req).await.unwrap();
            let req_str = std::str::from_utf8(&req[..n]).unwrap();
            assert!(req_str.starts_with("GET /secret HTTP/1.1\r\n"));
            assert!(req_str.contains("Host: bridge.example.com\r\n"));
            assert!(req_str.contains("Upgrade: websocket\r\n"));
            // Send 101 Switching Protocols immediately followed by raw Tor bytes in one write
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nTOR_OR_BYTES")
                .await
                .unwrap();
            server.flush().await.unwrap();
        });

        perform_webtunnel_upgrade(&mut client, "bridge.example.com", 443, "/secret")
            .await
            .unwrap();
        let mut rest = [0u8; 12];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"TOR_OR_BYTES");
        srv.await.unwrap();
    }
}

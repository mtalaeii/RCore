//! Single-port L4/L7 Multiplexer & Hot-Reloading Server Engine.
//!
//! Multiple inbounds configured on the same `(listen, port)` (e.g. `:443`) share a
//! single `TcpListener` with zero loopback hops:
//! - Multiple REALITY configs with different keys / shortIds / SNIs
//! - Multiple standard TLS configs routed by SNI -> ALPN / HTTP path / payload signature
//! - Transparent active-probe fallback splice to REALITY `dest` or decoy HTTP server
//! - Live hot-reload on inbound changes without dropping active connections

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::inbound::{self, ServerContext};
use crate::model::{InboundConfig, Protocol, Security, Transport};
use crate::net_util::{BoxStream, PrefixedStream};
use crate::syn_fp::ResolvedNatDevice;
use crate::transport::reality::{
    accept_reality, fallback_splice_to_dest, parse_client_hello, try_authenticate_reality,
};
use crate::transport::stream::{
    accept_httpupgrade, accept_ws, peek_http_info, serve_decoy_http, serve_grpc_h2,
};
use crate::transport::tls::{accept_tls, build_tls_acceptor};

struct RunningListeners {
    stop_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

pub struct ServerEngine {
    ctx: Arc<ServerContext>,
    running: AsyncMutex<Option<RunningListeners>>,
}

impl ServerEngine {
    pub fn new(ctx: Arc<ServerContext>) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            running: AsyncMutex::new(None),
        })
    }

    /// Start or hot-reload all enabled TCP and UDP inbounds from `Store`.
    /// Existing active proxy connections continue running uninterrupted.
    pub async fn reload(&self) {
        let mut guard = self.running.lock().await;
        if let Some(prev) = guard.take() {
            let _ = prev.stop_tx.send(true);
            for h in prev.handles {
                let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
            }
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let inbounds = self.ctx.store.read(|s| {
            s.inbounds
                .iter()
                .filter(|i| i.enabled)
                .cloned()
                .collect::<Vec<_>>()
        });

        let mut tcp_groups: HashMap<(String, u16), Vec<InboundConfig>> = HashMap::new();
        let mut hy2_inbounds: Vec<InboundConfig> = Vec::new();

        for inb in inbounds {
            if inb.protocol == Protocol::Hysteria2 {
                hy2_inbounds.push(inb);
            } else {
                tcp_groups
                    .entry((inb.listen.clone(), inb.port))
                    .or_default()
                    .push(inb);
            }
        }

        let mut handles = Vec::new();

        for ((listen, port), group) in tcp_groups {
            let ctx = self.ctx.clone();
            let rx = stop_rx.clone();
            let tags: Vec<String> = group.iter().map(|i| i.tag.clone()).collect();
            let h = tokio::spawn(async move {
                run_shared_tcp_port(ctx, listen, port, group, tags, rx).await;
            });
            handles.push(h);
        }

        for inb in hy2_inbounds {
            let ctx = self.ctx.clone();
            let rx = stop_rx.clone();
            let h = tokio::spawn(async move {
                if let Err(e) = inbound::hysteria2::run_hysteria2_inbound(ctx, inb.clone(), rx).await {
                    eprintln!("[engine] hysteria2 inbound '{}' stopped: {e:#}", inb.tag);
                }
            });
            handles.push(h);
        }

        *guard = Some(RunningListeners { stop_tx, handles });
    }

    pub async fn shutdown(&self) {
        let mut guard = self.running.lock().await;
        if let Some(prev) = guard.take() {
            let _ = prev.stop_tx.send(true);
            for h in prev.handles {
                h.abort();
            }
        }
    }
}

/// Pre-built TLS acceptors for a shared port (keyed by inbound ID).
struct SharedPortState {
    inbounds: Vec<InboundConfig>,
    tls_acceptors: HashMap<String, TlsAcceptor>,
}

async fn run_shared_tcp_port(
    ctx: Arc<ServerContext>,
    listen: String,
    port: u16,
    inbounds: Vec<InboundConfig>,
    tags: Vec<String>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let bind_addr = format!("{listen}:{port}");
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[engine] failed to bind TCP {bind_addr} for {tags:?}: {e}");
            return;
        }
    };

    let mut tls_acceptors = HashMap::new();
    for inb in &inbounds {
        if inb.security == Security::Tls {
            match build_tls_acceptor(&inb.tls) {
                Ok(acc) => {
                    tls_acceptors.insert(inb.id.clone(), acc);
                }
                Err(e) => {
                    eprintln!(
                        "[engine] failed to build TLS acceptor for '{}': {e:#}",
                        inb.tag
                    );
                }
            }
        }
    }

    if inbounds.len() > 1 {
        eprintln!(
            "[engine] single-port multiplexer listening on TCP {bind_addr} sharing {} configs: {}",
            inbounds.len(),
            tags.join(", ")
        );
    } else {
        eprintln!("[engine] listening on TCP {bind_addr} ({})", tags.join(", "));
    }

    let port_state = Arc::new(SharedPortState {
        inbounds,
        tls_acceptors,
    });

    loop {
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp, peer)) => {
                        let _ = tcp.set_nodelay(true);
                        let ctx = ctx.clone();
                        let ps = port_state.clone();
                        tokio::spawn(async move {
                            handle_shared_tcp_conn(ctx, ps, tcp, peer).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[engine] accept error on {bind_addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

async fn handle_shared_tcp_conn(
    ctx: Arc<ServerContext>,
    ps: Arc<SharedPortState>,
    mut tcp: TcpStream,
    peer: SocketAddr,
) {
    let (syn_enabled, tsval_win) = ctx
        .store
        .read(|s| (s.settings.enable_syn_fingerprint, s.settings.tsval_window_secs));
    let nat_dev = ctx.syn_tracker.resolve_device(peer, tsval_win, syn_enabled);

    // Fast path: single plain TCP inbound on this port (no TLS/REALITY demux needed)
    if ps.inbounds.len() == 1 && ps.inbounds[0].security == Security::None {
        let inb = ps.inbounds[0].clone();
        dispatch_after_security(ctx, inb, Box::new(tcp), peer, nat_dev).await;
        return;
    }

    // Peek the first 5 bytes to detect TLS ClientHello vs plain TCP/HTTP.
    // If the first byte is 0x16 (TLS Handshake) and the client fragmented the TCP segment
    // (e.g. DPI-bypass `sni_split` / `fragment`), finish reading all 5 header bytes!
    let mut hdr = [0u8; 5];
    let mut n = match tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut hdr)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
        Ok(Ok(n)) => n,
    };
    if n < 5 && hdr[0] == 0x16 {
        while n < 5 {
            match tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut hdr[n..])).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(m)) => n += m,
            }
        }
    }

    // Is this a TLS ClientHello record (`16 03 01..03 <len>`)?
    if n == 5 && hdr[0] == 0x16 && hdr[1] == 0x03 {
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len > 0 && rec_len <= 16384 {
            let mut body = vec![0u8; rec_len];
            if tokio::time::timeout(Duration::from_secs(10), tcp.read_exact(&mut body))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
            {
                let mut raw_record = Vec::with_capacity(5 + rec_len);
                raw_record.extend_from_slice(&hdr);
                raw_record.extend_from_slice(&body);

                // Reassemble TLS ClientHello if a DPI-bypass fragmenter split it across
                // multiple TLS Handshake records (`16 03 ..`).
                let mut hs_bytes = body;
                if hs_bytes.len() >= 4 && hs_bytes[0] == 0x01 {
                    let expected_hs = 4
                        + (((hs_bytes[1] as usize) << 16)
                            | ((hs_bytes[2] as usize) << 8)
                            | (hs_bytes[3] as usize));
                    while hs_bytes.len() < expected_hs && hs_bytes.len() < 16384 {
                        let mut nhdr = [0u8; 5];
                        if tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut nhdr))
                            .await
                            .map(|r| r.is_ok())
                            .unwrap_or(false)
                            && nhdr[0] == 0x16
                            && nhdr[1] == 0x03
                        {
                            let nlen = u16::from_be_bytes([nhdr[3], nhdr[4]]) as usize;
                            if nlen == 0 || nlen > 16384 {
                                break;
                            }
                            let mut nbody = vec![0u8; nlen];
                            if tokio::time::timeout(
                                Duration::from_secs(5),
                                tcp.read_exact(&mut nbody),
                            )
                            .await
                            .map(|r| r.is_ok())
                            .unwrap_or(false)
                            {
                                raw_record.extend_from_slice(&nhdr);
                                raw_record.extend_from_slice(&nbody);
                                hs_bytes.extend_from_slice(&nbody);
                                continue;
                            }
                        }
                        break;
                    }
                }

                if let Ok(ch) = parse_client_hello(&hs_bytes) {
                    // 1. Check all REALITY inbounds on this port
                    let max_clock_skew = ctx.store.read(|s| s.settings.max_clock_skew_secs);
                    for inb in ps.inbounds.iter().filter(|i| i.security == Security::Reality) {
                        if let Some(auth) = try_authenticate_reality(&ch, &inb.reality, max_clock_skew) {
                            let alpn_override = match inb.transport {
                                Transport::Grpc => Some("h2"),
                                Transport::Ws | Transport::HttpUpgrade => Some("http/1.1"),
                                Transport::Tcp => None,
                            };
                            match accept_reality(Box::new(tcp), &ch, &auth, alpn_override).await {
                                Ok(reality_conn) => {
                                    if inb.protocol == Protocol::Vless
                                        && inb.transport == Transport::Tcp
                                        && inb.flow.eq_ignore_ascii_case("xtls-rprx-vision")
                                    {
                                        inbound::vless::handle_vless_vision(
                                            ctx,
                                            inb.clone(),
                                            reality_conn,
                                            peer,
                                            nat_dev,
                                        )
                                        .await;
                                    } else {
                                        let stream = reality_conn.into_box_stream();
                                        dispatch_after_security(
                                            ctx,
                                            inb.clone(),
                                            stream,
                                            peer,
                                            nat_dev,
                                        )
                                        .await;
                                    }
                                }
                                Err(e) => {
                                    eprintln!("[reality] handshake failed for '{}': {e:#}", inb.tag);
                                }
                            }
                            return;
                        }
                    }

                    // 2. Check standard TLS inbounds on this port by SNI
                    let sni = ch.sni.as_deref().unwrap_or("");
                    let mut tls_matches: Vec<&InboundConfig> = ps
                        .inbounds
                        .iter()
                        .filter(|i| {
                            i.security == Security::Tls
                                && !i.tls.sni.is_empty()
                                && i.tls.sni.eq_ignore_ascii_case(sni)
                        })
                        .collect();
                    if tls_matches.is_empty() {
                        tls_matches = ps
                            .inbounds
                            .iter()
                            .filter(|i| i.security == Security::Tls && i.tls.sni.is_empty())
                            .collect();
                    }

                    if !tls_matches.is_empty() {
                        if let Some(acc) = ps.tls_acceptors.get(&tls_matches[0].id) {
                            let prefixed: BoxStream =
                                Box::new(PrefixedStream::new(raw_record, tcp));
                            match accept_tls(prefixed, acc).await {
                                Ok((tls_stream, alpn)) => {
                                    let owned: Vec<InboundConfig> =
                                        tls_matches.into_iter().cloned().collect();
                                    dispatch_tls_group(ctx, owned, tls_stream, alpn, peer, nat_dev)
                                        .await;
                                }
                                Err(e) => {
                                    eprintln!("[tls] handshake failed from {peer}: {e:#}");
                                }
                            }
                            return;
                        }
                    }

                    // 3. Unauthorized / active probe -> transparent splice to REALITY dest or TLS fallback
                    let fallback = ps
                        .inbounds
                        .iter()
                        .find(|i| i.security == Security::Reality && !i.reality.dest.is_empty())
                        .map(|i| i.reality.dest.clone())
                        .or_else(|| {
                            ps.inbounds
                                .iter()
                                .find(|i| !i.tls.fallback_dest.is_empty())
                                .map(|i| i.tls.fallback_dest.clone())
                        });
                    if let Some(dest) = fallback {
                        let replay: BoxStream = Box::new(PrefixedStream::new(raw_record, tcp));
                        fallback_splice_to_dest(replay, &dest).await;
                    }
                    return;
                }
            }
        }
    }

    // Non-TLS traffic arriving on a shared port
    let prefixed: BoxStream = Box::new(PrefixedStream::new(hdr[..n].to_vec(), tcp));
    let plain_inbounds: Vec<InboundConfig> = ps
        .inbounds
        .iter()
        .filter(|i| i.security == Security::None)
        .cloned()
        .collect();
    if !plain_inbounds.is_empty() {
        dispatch_tls_group(ctx, plain_inbounds, prefixed, None, peer, nat_dev).await;
        return;
    }

    // Fallback splice for non-TLS probes hitting a REALITY port
    if let Some(inb) = ps
        .inbounds
        .iter()
        .find(|i| i.security == Security::Reality && !i.reality.dest.is_empty())
    {
        fallback_splice_to_dest(prefixed, &inb.reality.dest).await;
    }
}

/// Demultiplex multiple inbounds sharing the same TLS terminator (or plain TCP port)
/// by ALPN (`h2` -> gRPC), HTTP path (`/ws`, `/httpupgrade`), or protocol payload (Trojan/VLESS/VMess).
async fn dispatch_tls_group(
    ctx: Arc<ServerContext>,
    group: Vec<InboundConfig>,
    mut stream: BoxStream,
    alpn: Option<String>,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    if group.len() == 1 {
        dispatch_after_security(ctx, group[0].clone(), stream, peer, nat_dev).await;
        return;
    }

    // Peek enough decrypted/plain application bytes to demux L7 reliably
    // (critical when `stream` is a `PrefixedStream` holding only the 5-byte TLS probe prefix!).
    let mut peek_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
        Ok(Ok(n)) => n,
    };
    peek_buf.extend_from_slice(&tmp[..n]);

    let looks_like_http = |b: &[u8]| {
        b.starts_with(b"GET ")
            || b.starts_with(b"POST ")
            || b.starts_with(b"HEAD ")
            || b.starts_with(b"PUT ")
            || b.starts_with(b"DELETE ")
            || b.starts_with(b"OPTIONS ")
            || b.starts_with(b"PATCH ")
            || b.starts_with(b"PRI ")
    };
    while peek_buf.len() < 4096 {
        let need_more = if looks_like_http(&peek_buf) {
            if peek_buf.starts_with(b"PRI ") {
                peek_buf.len() < 24
            } else {
                !peek_buf.windows(4).any(|w| w == b"\r\n\r\n")
            }
        } else {
            peek_buf.len() < 58
        };
        if !need_more {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(150), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(m)) => peek_buf.extend_from_slice(&tmp[..m]),
        }
    }

    // 1. HTTP/2 gRPC detection
    let is_h2 = alpn.as_deref() == Some("h2")
        || peek_buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    if is_h2 {
        if let Some(inb) = group.iter().find(|i| i.transport == Transport::Grpc) {
            let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
            dispatch_after_security(ctx, inb.clone(), full, peer, nat_dev).await;
            return;
        }
    }

    // 2. HTTP/1.1 path routing (WS / HTTPUpgrade)
    if let Some(http_info) = peek_http_info(&peek_buf) {
        // Choose longest matching ws_path across WS / HTTPUpgrade inbounds
        let mut best: Option<&InboundConfig> = None;
        let mut best_len = 0usize;
        for inb in group
            .iter()
            .filter(|i| matches!(i.transport, Transport::Ws | Transport::HttpUpgrade))
        {
            let p = if inb.ws_path.is_empty() {
                "/"
            } else {
                inb.ws_path.as_str()
            };
            let host_ok = inb.ws_host.is_empty()
                || inb.ws_host.eq_ignore_ascii_case(&http_info.host);
            if host_ok && (p == "/" || http_info.path.starts_with(p)) && p.len() >= best_len {
                best = Some(inb);
                best_len = p.len();
            }
        }
        if let Some(inb) = best {
            let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
            dispatch_after_security(ctx, inb.clone(), full, peer, nat_dev).await;
            return;
        }
        // Unmatched HTTP request -> fallback or decoy page
        let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
        if let Some(fb) = group
            .iter()
            .find(|i| !i.tls.fallback_dest.is_empty())
            .map(|i| i.tls.fallback_dest.clone())
        {
            fallback_splice_to_dest(full, &fb).await;
        } else {
            serve_decoy_http(full).await;
        }
        return;
    }

    // 3. Trojan signature detection (56 ASCII hex chars + "\r\n")
    if peek_buf.len() >= 58
        && peek_buf[56] == b'\r'
        && peek_buf[57] == b'\n'
        && peek_buf[..56].iter().all(|b| b.is_ascii_hexdigit())
    {
        if let Some(inb) = group
            .iter()
            .find(|i| i.protocol == Protocol::Trojan && i.transport == Transport::Tcp)
        {
            let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
            dispatch_after_security(ctx, inb.clone(), full, peer, nat_dev).await;
            return;
        }
    }

    // 4. VLESS version 0x00 detection
    if peek_buf.len() >= 18 && peek_buf[0] == 0x00 {
        if let Some(inb) = group
            .iter()
            .find(|i| i.protocol == Protocol::Vless && i.transport == Transport::Tcp)
        {
            let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
            dispatch_after_security(ctx, inb.clone(), full, peer, nat_dev).await;
            return;
        }
    }

    // 5. Fallback to first TCP inbound (e.g. VMess or Shadowsocks) or decoy
    let full: BoxStream = Box::new(PrefixedStream::new(peek_buf, stream));
    if let Some(inb) = group.iter().find(|i| i.transport == Transport::Tcp) {
        dispatch_after_security(ctx, inb.clone(), full, peer, nat_dev).await;
    } else if let Some(fb) = group
        .iter()
        .find(|i| !i.tls.fallback_dest.is_empty())
        .map(|i| i.tls.fallback_dest.clone())
    {
        fallback_splice_to_dest(full, &fb).await;
    } else {
        serve_decoy_http(full).await;
    }
}

async fn dispatch_after_security(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    stream: BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    match inb.transport {
        Transport::Tcp => {
            inbound::dispatch_tcp_inbound(ctx, inb, stream, peer, nat_dev).await;
        }
        Transport::Ws => {
            match accept_ws(stream, &inb.ws_path, &inb.ws_host).await {
                Ok(ws_stream) => {
                    inbound::dispatch_tcp_inbound(ctx, inb, ws_stream, peer, nat_dev).await;
                }
                Err(e) => {
                    eprintln!("[ws] '{}' handshake failed from {peer}: {e:#}", inb.tag);
                }
            }
        }
        Transport::HttpUpgrade => {
            match accept_httpupgrade(stream, &inb.ws_path, &inb.ws_host).await {
                Ok(hu_stream) => {
                    inbound::dispatch_tcp_inbound(ctx, inb, hu_stream, peer, nat_dev).await;
                }
                Err(e) => {
                    eprintln!("[httpupgrade] '{}' handshake failed from {peer}: {e:#}", inb.tag);
                }
            }
        }
        Transport::Grpc => {
            let service = inb.grpc_service_name.clone();
            let tag = inb.tag.clone();
            if let Err(e) = serve_grpc_h2(stream, service, move |rpc_stream| {
                let ctx = ctx.clone();
                let inb = inb.clone();
                let nat_dev = nat_dev.clone();
                async move {
                    inbound::dispatch_tcp_inbound(ctx, inb, rpc_stream, peer, nat_dev).await;
                }
            })
            .await
            {
                eprintln!("[grpc] '{tag}' h2 session failed from {peer}: {e:#}");
            }
        }
    }
}

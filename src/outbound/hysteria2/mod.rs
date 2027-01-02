//! 100% pure-Rust Hysteria2 outbound powered by `quinn` (QUIC + rustls/ring):
//! - HTTP/3 masqueraded authentication (`POST https://hysteria/auth` -> status `233`)
//! - Optional Salamander UDP obfuscation (BLAKE2b-256) via `quinn::AsyncUdpSocket`
//! - Multiplexed QUIC bidirectional TCP streams (`0x401` TCPRequest / TCPResponse, zero-copy)
//! - Multiplexed QUIC unreliable datagrams for UDP relay with fragmentation & reassembly
//! - Strict interface pinning (`SO_BINDTODEVICE` / `IP_UNICAST_IF`) for TUN loop protection

pub mod protocol;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream,
    Runtime, SendStream, TokioRuntime, TransportConfig, UdpPoller,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::common::{BoxPacketConn, BoxStream, PacketConn, TargetAddr};
use crate::outbound::Outbound;
use crate::transport::tls::build_rustls_client_config;
use crate::{log_debug, log_info};

use protocol::{
    build_h3_client_control_stream, build_hy2_auth_request, decode_udp_datagram, encode_tcp_request,
    encode_udp_datagrams, read_hy2_auth_response, read_tcp_response,
    salamander_deobfuscate_in_place, salamander_obfuscate, UdpDefragmenter, HY2_AUTH_STATUS_OK,
    SALAMANDER_SALT_LEN,
};

/// Bind a standard non-blocking UDP socket, optionally pinned to a WAN interface
/// so QUIC traffic bypasses TUN routes and cannot loop.
fn bind_std_udp(v6: bool, bind_iface: Option<&str>) -> Result<std::net::UdpSocket> {
    let bind_addr: SocketAddr = if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = std::net::UdpSocket::bind(bind_addr)
        .with_context(|| format!("binding UDP socket {bind_addr} for Hysteria2"))?;
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_iface {
        crate::common::bind_to_device(&sock, iface).with_context(|| {
            format!("refusing to bind Hysteria2 UDP unbound while TUN is active (WAN '{iface}')")
        })?;
    }
    #[cfg(target_os = "macos")]
    if let Some(iface) = bind_iface {
        crate::common::bind_to_device_macos(&sock, iface, v6).with_context(|| {
            format!("refusing to bind Hysteria2 UDP unbound while TUN is active (WAN '{iface}')")
        })?;
    }
    #[cfg(windows)]
    if let Some(iface) = bind_iface {
        crate::common::bind_to_interface_index(&sock, iface, v6).with_context(|| {
            format!("refusing to bind Hysteria2 UDP unbound while TUN is active (WAN '{iface}')")
        })?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let _ = bind_iface;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// `quinn::AsyncUdpSocket` wrapper implementing Hysteria2 Salamander UDP obfuscation.
#[derive(Debug)]
struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: Vec<u8>,
}

impl SalamanderSocket {
    fn new(inner: Arc<dyn AsyncUdpSocket>, psk: Vec<u8>) -> Self {
        Self { inner, psk }
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let obfs = salamander_obfuscate(&self.psk, transmit.contents);
        let wrapped = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfs,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                let mut kept = 0usize;
                for i in 0..count {
                    let raw_len = meta[i].len;
                    if raw_len < SALAMANDER_SALT_LEN {
                        continue;
                    }
                    let plain_len =
                        salamander_deobfuscate_in_place(&self.psk, &mut bufs[i][..raw_len]);
                    if kept != i {
                        let tmp = bufs[i][..plain_len].to_vec();
                        bufs[kept][..plain_len].copy_from_slice(&tmp);
                        meta[kept] = meta[i];
                    }
                    meta[kept].len = plain_len;
                    meta[kept].stride = plain_len;
                    kept += 1;
                }
                if kept == 0 {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(kept))
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// Zero-copy `AsyncRead + AsyncWrite` wrapper over a QUIC bidirectional stream.
struct Hy2TcpStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

type UdpSessionMap = Arc<StdMutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;

struct Hy2Session {
    _endpoint: Endpoint,
    conn: Connection,
    _ctrl_send: SendStream,
    udp_enabled: bool,
    udp_sessions: UdpSessionMap,
    next_udp_session: AtomicU32,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

struct Hy2UdpConn {
    session: Arc<Hy2Session>,
    session_id: u32,
    target_addr: String,
    packet_id: AtomicU16,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

impl Drop for Hy2UdpConn {
    fn drop(&mut self) {
        if let Ok(mut map) = self.session.udp_sessions.lock() {
            map.remove(&self.session_id);
        }
    }
}

#[async_trait]
impl PacketConn for Hy2UdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        let max_dgram = self.session.conn.max_datagram_size().unwrap_or(1200);
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let dgrams =
            encode_udp_datagrams(self.session_id, pid, &self.target_addr, data, max_dgram)?;
        for d in dgrams {
            self.session
                .conn
                .send_datagram(Bytes::from(d))
                .map_err(|e| anyhow!("Hysteria2 send_datagram failed: {e}"))?;
        }
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("Hysteria2 UDP session closed"))
    }
}

fn format_target_addr(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => v4.to_string(),
        TargetAddr::Ip(SocketAddr::V6(v6)) => v6.to_string(),
        TargetAddr::Domain(host, port) => {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

pub struct Hysteria2Outbound {
    tag: String,
    server_addr: SocketAddr,
    server_host: String,
    password: String,
    sni: String,
    alpn: Vec<String>,
    allow_insecure: bool,
    obfs_salamander: Option<String>,
    down_mbps: u64,
    bind_iface: Option<String>,
    session: AsyncMutex<Option<Arc<Hy2Session>>>,
}

impl Hysteria2Outbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        server_addr: SocketAddr,
        server_host: String,
        password: String,
        sni: String,
        alpn: Vec<String>,
        allow_insecure: bool,
        obfs_salamander: Option<String>,
        down_mbps: u64,
        bind_iface: Option<String>,
    ) -> Self {
        Self {
            tag,
            server_addr,
            server_host,
            password,
            sni,
            alpn,
            allow_insecure,
            obfs_salamander,
            down_mbps,
            bind_iface,
            session: AsyncMutex::new(None),
        }
    }

    async fn get_or_connect_session(&self) -> Result<Arc<Hy2Session>> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            if s.conn.close_reason().is_none() {
                return Ok(s.clone());
            }
            log_debug!("hysteria2", "[{}] previous QUIC session closed; reconnecting", self.tag);
        }

        let alpn = if self.alpn.is_empty() {
            vec!["h3".to_string()]
        } else {
            self.alpn.clone()
        };
        let tls_cfg = build_rustls_client_config(&alpn, self.allow_insecure)?;
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| anyhow!("Hysteria2 '{}': invalid QUIC TLS config: {e}", self.tag))?;

        let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if let Ok(idle) = IdleTimeout::try_from(Duration::from_secs(30)) {
            transport.max_idle_timeout(Some(idle));
        }
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(1024 * 1024);
        transport.initial_mtu(1200);
        client_cfg.transport_config(Arc::new(transport));

        let std_sock = bind_std_udp(self.server_addr.is_ipv6(), self.bind_iface.as_deref())?;
        let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let mut endpoint = if let Some(ref obfs_pw) = self.obfs_salamander {
            let inner = runtime
                .wrap_udp_socket(std_sock)
                .context("wrapping UDP socket for Hysteria2 Salamander")?;
            let wrapped: Arc<dyn AsyncUdpSocket> =
                Arc::new(SalamanderSocket::new(inner, obfs_pw.as_bytes().to_vec()));
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, wrapped, runtime)
                .context("creating Hysteria2 Salamander QUIC endpoint")?
        } else {
            Endpoint::new(EndpointConfig::default(), None, std_sock, runtime)
                .context("creating Hysteria2 QUIC endpoint")?
        };
        endpoint.set_default_client_config(client_cfg);

        let sni = if self.sni.is_empty() {
            self.server_host.as_str()
        } else {
            self.sni.as_str()
        };
        let conn = endpoint
            .connect(self.server_addr, sni)
            .with_context(|| {
                format!(
                    "Hysteria2 '{}': initiating QUIC connect to {} (sni={sni})",
                    self.tag, self.server_addr
                )
            })?
            .await
            .with_context(|| format!("Hysteria2 '{}': QUIC handshake failed", self.tag))?;

        // 1. Open HTTP/3 client control stream (kept open for connection lifetime)
        let mut ctrl_send = conn
            .open_uni()
            .await
            .context("Hysteria2: opening HTTP/3 control stream")?;
        ctrl_send
            .write_all(&build_h3_client_control_stream())
            .await
            .context("Hysteria2: writing HTTP/3 SETTINGS")?;

        // 2. Authenticate via HTTP/3 POST https://hysteria/auth (expect status 233)
        let cc_rx = self.down_mbps.saturating_mul(125_000);
        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .context("Hysteria2: opening HTTP/3 auth stream")?;
        auth_send
            .write_all(&build_hy2_auth_request(&self.password, cc_rx))
            .await
            .context("Hysteria2: sending auth headers")?;
        auth_send
            .finish()
            .map_err(|e| anyhow!("Hysteria2: finishing auth stream: {e}"))?;

        let auth_resp = tokio::time::timeout(
            Duration::from_secs(10),
            read_hy2_auth_response(&mut auth_recv),
        )
        .await
        .context("Hysteria2: auth response timed out")??;
        if auth_resp.status != HY2_AUTH_STATUS_OK {
            bail!(
                "Hysteria2 '{}': authentication rejected (HTTP/3 status {}, expected {HY2_AUTH_STATUS_OK}; check password)",
                self.tag,
                auth_resp.status
            );
        }
        log_info!(
            "hysteria2",
            "[{}] authenticated over QUIC (udp={}, server_cc_rx={:?})",
            self.tag,
            auth_resp.udp_enabled,
            auth_resp.server_cc_rx
        );

        // 3. Background task: drain server unidirectional streams (H3 control/QPACK)
        let conn_uni = conn.clone();
        let uni_task = tokio::spawn(async move {
            while let Ok(mut u) = conn_uni.accept_uni().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut u, &mut tokio::io::sink()).await;
                });
            }
        });

        // 4. Background task: demultiplex & reassemble incoming QUIC UDP datagrams
        let udp_sessions: UdpSessionMap = Arc::new(StdMutex::new(HashMap::new()));
        let udp_map = udp_sessions.clone();
        let conn_dgram = conn.clone();
        let dgram_task = tokio::spawn(async move {
            let mut defrag = UdpDefragmenter::new();
            while let Ok(dgram) = conn_dgram.read_datagram().await {
                if let Ok(frag) = decode_udp_datagram(&dgram) {
                    if let Some((sid, payload)) = defrag.feed(frag) {
                        let tx_opt = udp_map.lock().ok().and_then(|m| m.get(&sid).cloned());
                        if let Some(tx) = tx_opt {
                            let _ = tx.try_send(payload);
                        }
                    }
                }
            }
        });

        let sess = Arc::new(Hy2Session {
            _endpoint: endpoint,
            conn,
            _ctrl_send: ctrl_send,
            udp_enabled: auth_resp.udp_enabled,
            udp_sessions,
            next_udp_session: AtomicU32::new(1),
            tasks: vec![uni_task, dgram_task],
        });
        *guard = Some(sess.clone());
        Ok(sess)
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let sess = self.get_or_connect_session().await?;
        let (mut send, mut recv) = sess
            .conn
            .open_bi()
            .await
            .with_context(|| format!("Hysteria2 '{}': opening TCP stream to {target}", self.tag))?;

        let addr_str = format_target_addr(target);
        let req = encode_tcp_request(&addr_str)?;
        send.write_all(&req)
            .await
            .with_context(|| format!("Hysteria2 '{}': writing TCPRequest for {addr_str}", self.tag))?;

        read_tcp_response(&mut recv)
            .await
            .with_context(|| format!("Hysteria2 '{}': reading TCPResponse for {addr_str}", self.tag))?;

        Ok(Box::new(Hy2TcpStream { send, recv }))
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let sess = self.get_or_connect_session().await?;
        if !sess.udp_enabled {
            bail!("Hysteria2 '{}': server did not enable UDP relay (hysteria-udp != true)", self.tag);
        }
        let sid = sess.next_udp_session.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        {
            let mut map = sess
                .udp_sessions
                .lock()
                .map_err(|_| anyhow!("Hysteria2 UDP session lock poisoned"))?;
            map.insert(sid, tx);
        }
        Ok(Box::new(Hy2UdpConn {
            session: sess,
            session_id: sid,
            target_addr: format_target_addr(target),
            packet_id: AtomicU16::new(0),
            rx: AsyncMutex::new(rx),
        }))
    }
}

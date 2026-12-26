//! Pure-Rust VLESS outbound supporting TCP (`0x01`), UDP (`0x02`),
//! XTLS-RPRX-Vision flow, and all shared transports (TCP/WS/HTTPUpgrade/gRPC +
//! None/TLS/REALITY).

pub mod vision;

use std::net::{IpAddr, SocketAddr};

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::common::{BoxPacketConn, BoxStream, ManagedStream, PacketConn, TargetAddr};
use crate::log_warn;
use crate::outbound::Outbound;
use crate::transport::{dial_transport, dial_vision_transport, SecurityConfig, TransportConfig};

const VLESS_VERSION: u8 = 0x00;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

/// Encode VLESS request header:
/// `ver(1) | uuid(16) | addons_len(1) | addons | cmd(1) | port(2 BE) | atyp(1) | addr`
pub fn build_request_header(
    uuid: &Uuid,
    flow: &str,
    cmd: u8,
    host: &str,
    port: u16,
) -> Result<Vec<u8>> {
    // Protobuf Addons { string Flow = 1; } -> tag 0x0a + len + bytes
    let addons = if !flow.is_empty() && cmd == CMD_TCP {
        if flow.len() > 127 {
            bail!("VLESS flow name too long");
        }
        let mut a = Vec::with_capacity(2 + flow.len());
        a.push(0x0a);
        a.push(flow.len() as u8);
        a.extend_from_slice(flow.as_bytes());
        a
    } else {
        Vec::new()
    };

    let mut h = Vec::with_capacity(64 + addons.len());
    h.push(VLESS_VERSION);
    h.extend_from_slice(uuid.as_bytes());
    h.push(addons.len() as u8);
    h.extend_from_slice(&addons);
    h.push(cmd);
    h.extend_from_slice(&port.to_be_bytes());

    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            h.push(0x01);
            h.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            h.push(0x03);
            h.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.is_empty() || host.len() > 255 {
                bail!("invalid target domain '{host}'");
            }
            h.push(0x02);
            h.push(host.len() as u8);
            h.extend_from_slice(host.as_bytes());
        }
    }
    Ok(h)
}

/// Wrap an already-dialed transport `BoxStream` as a standard VLESS TCP stream
/// (writes VLESS header on connect, strips VLESS response header on first read).
pub async fn wrap_vless_tcp(mut stream: BoxStream, header: Vec<u8>) -> Result<BoxStream> {
    stream.write_all(&header).await?;
    stream.flush().await?;

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    // Uplink: raw passthrough
    let up_task = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut app_r, &mut net_w).await;
        let _ = net_w.shutdown().await;
    });

    // Downlink: strip VLESS response header `[ver: 0x00, addons_len, ...addons]` then raw copy
    let dn_task = tokio::spawn(async move {
        let mut rh = [0u8; 2];
        match net_r.read_exact(&mut rh).await {
            Ok(_) if rh[0] == VLESS_VERSION => {
                if rh[1] > 0 {
                    let mut skip = vec![0u8; rh[1] as usize];
                    if let Err(e) = net_r.read_exact(&mut skip).await {
                        log_warn!("vless", "failed reading VLESS response addons: {e}");
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }
                if let Err(e) = tokio::io::copy(&mut net_r, &mut app_w).await {
                    if e.kind() != std::io::ErrorKind::BrokenPipe
                        && e.kind() != std::io::ErrorKind::ConnectionReset
                    {
                        log_warn!("vless", "downlink copy error: {e}");
                    }
                }
            }
            Ok(_) => {
                log_warn!(
                    "vless",
                    "unexpected VLESS response version {} (expected {VLESS_VERSION})",
                    rh[0]
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => {
                log_warn!("vless", "failed reading VLESS response header: {e}");
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
}

struct VlessUdpConn {
    tx: mpsc::Sender<Vec<u8>>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for VlessUdpConn {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[async_trait]
impl PacketConn for VlessUdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| anyhow!("vless udp uplink closed"))
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("vless udp downlink closed"))
    }
}

/// Wrap an already-dialed transport `BoxStream` as a VLESS UDP session (`[len: u16 BE][pkt]`).
pub async fn wrap_vless_udp(mut stream: BoxStream, header: Vec<u8>) -> Result<BoxPacketConn> {
    stream.write_all(&header).await?;
    stream.flush().await?;

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(16);
    let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(16);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    let up_task = tokio::spawn(async move {
        while let Some(pkt) = up_rx.recv().await {
            if pkt.is_empty() || pkt.len() > u16::MAX as usize {
                continue;
            }
            let mut frame = Vec::with_capacity(2 + pkt.len());
            frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            frame.extend_from_slice(&pkt);
            if net_w.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = net_w.shutdown().await;
    });

    let dn_task = tokio::spawn(async move {
        let mut rh = [0u8; 2];
        if net_r.read_exact(&mut rh).await.is_err() || rh[0] != VLESS_VERSION {
            return;
        }
        if rh[1] > 0 {
            let mut skip = vec![0u8; rh[1] as usize];
            if net_r.read_exact(&mut skip).await.is_err() {
                return;
            }
        }
        loop {
            let mut lb = [0u8; 2];
            if net_r.read_exact(&mut lb).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(lb) as usize;
            let mut pkt = vec![0u8; len];
            if net_r.read_exact(&mut pkt).await.is_err() {
                break;
            }
            if dn_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });

    Ok(Box::new(VlessUdpConn {
        tx: up_tx,
        rx: AsyncMutex::new(dn_rx),
        tasks: [up_task, dn_task],
    }))
}

pub struct VlessOutbound {
    tag: String,
    server_addr: SocketAddr,
    server_host: String,
    uuid: Uuid,
    flow: String,
    security: SecurityConfig,
    transport: TransportConfig,
    bind_iface: Option<String>,
}

impl VlessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        server_addr: SocketAddr,
        server_host: String,
        uuid: Uuid,
        flow: String,
        security: SecurityConfig,
        transport: TransportConfig,
        bind_iface: Option<String>,
    ) -> Self {
        Self {
            tag,
            server_addr,
            server_host,
            uuid,
            flow,
            security,
            transport,
            bind_iface,
        }
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let use_vision = self.flow.eq_ignore_ascii_case("xtls-rprx-vision")
            && self.security.is_tls_or_reality()
            && matches!(self.transport, TransportConfig::Tcp);

        let flow_wire = if use_vision { "xtls-rprx-vision" } else { "" };
        let header = build_request_header(
            &self.uuid,
            flow_wire,
            CMD_TCP,
            &target.host(),
            target.port(),
        )?;

        if use_vision {
            let conn = dial_vision_transport(
                self.server_addr,
                &self.server_host,
                self.bind_iface.as_deref(),
                &self.security,
            )
            .await?;
            Ok(vision::wrap_vision(conn, *self.uuid.as_bytes(), header))
        } else {
            let stream = dial_transport(
                self.server_addr,
                &self.server_host,
                self.bind_iface.as_deref(),
                &self.security,
                &self.transport,
            )
            .await?;
            wrap_vless_tcp(stream, header).await
        }
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let stream = dial_transport(
            self.server_addr,
            &self.server_host,
            self.bind_iface.as_deref(),
            &self.security,
            &self.transport,
        )
        .await?;
        let header = build_request_header(&self.uuid, "", CMD_UDP, &target.host(), target.port())?;
        wrap_vless_udp(stream, header).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vless_tcp_and_udp_wire_roundtrip() {
        let uuid = Uuid::from_bytes([0x11u8; 16]);

        // 1. TCP
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let hdr = build_request_header(&uuid, "", CMD_TCP, "example.com", 443).unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            let n = s_io.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0);
            assert_eq!(&buf[1..17], uuid.as_bytes());
            assert_eq!(buf[17], 0); // addons len
            assert_eq!(buf[18], CMD_TCP);
            assert_eq!(u16::from_be_bytes([buf[19], buf[20]]), 443);
            assert_eq!(buf[21], 0x02); // domain
            let dlen = buf[22] as usize;
            assert_eq!(&buf[23..23 + dlen], b"example.com");
            let mut body = buf[23 + dlen..n].to_vec();
            if body.is_empty() {
                let mut b = [0u8; 16];
                let m = s_io.read(&mut b).await.unwrap();
                body.extend_from_slice(&b[..m]);
            }
            assert_eq!(&body, b"ping");
            s_io.write_all(&[0x00, 0x00]).await.unwrap();
            s_io.write_all(b"pong").await.unwrap();
            s_io.shutdown().await.unwrap();
        });
        let mut s = wrap_vless_tcp(Box::new(c_io), hdr).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        srv.await.unwrap();

        // 2. UDP
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let hdr = build_request_header(&uuid, "", CMD_UDP, "1.1.1.1", 53).unwrap();
        let srv = tokio::spawn(async move {
            let mut h = [0u8; 26]; // 1+16+1+1+2+1+4
            s_io.read_exact(&mut h).await.unwrap();
            assert_eq!(h[18], CMD_UDP);
            let mut lb = [0u8; 2];
            s_io.read_exact(&mut lb).await.unwrap();
            let mut pkt = vec![0u8; u16::from_be_bytes(lb) as usize];
            s_io.read_exact(&mut pkt).await.unwrap();
            assert_eq!(&pkt, b"dns-q");
            s_io.write_all(&[0x00, 0x00, 0x00, 0x05]).await.unwrap();
            s_io.write_all(b"dns-r").await.unwrap();
        });
        let udp = wrap_vless_udp(Box::new(c_io), hdr).await.unwrap();
        udp.send(b"dns-q").await.unwrap();
        assert_eq!(udp.recv().await.unwrap(), b"dns-r");
        srv.await.unwrap();
    }
}

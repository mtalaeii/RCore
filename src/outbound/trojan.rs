//! 100% pure-Rust Trojan outbound supporting TCP (`0x01`), UDP (`0x03`),
//! and all shared transports (TCP/WS/HTTPUpgrade/gRPC + None/TLS/REALITY).
//!
//! Wire format:
//! - Request header: `[hex(SHA224(password)): 56B][\r\n][cmd: 1B][SOCKS5_ADDR][\r\n]`
//! - TCP (`0x01`): raw bidirectional stream immediately following the request header.
//! - UDP (`0x03`): framed packets `[SOCKS5_ADDR][len: u16 BE][\r\n][payload: len bytes]`.

use std::net::{IpAddr, SocketAddr};

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::common::{BoxPacketConn, BoxStream, PacketConn, TargetAddr};
use crate::outbound::Outbound;
use crate::transport::{dial_transport, SecurityConfig, TransportConfig};

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Compute the 56-byte lowercase ASCII hex SHA-224 digest of a Trojan password.
pub fn password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let hex_str = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

/// Encode a `TargetAddr` in standard SOCKS5 address format: `[ATYP][ADDR][PORT BE]`.
pub fn encode_socks5_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return encode_socks5_addr(&TargetAddr::Ip(SocketAddr::new(ip, *port)), out);
            }
            if host.is_empty() || host.len() > 255 {
                bail!("invalid Trojan target domain '{host}'");
            }
            out.push(ATYP_DOMAIN);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Read and discard a SOCKS5 address `[ATYP][ADDR][PORT BE]` from an async stream.
async fn skip_socks5_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<()> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6]; // 4B IPv4 + 2B port
            r.read_exact(&mut buf).await?;
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18]; // 16B IPv6 + 2B port
            r.read_exact(&mut buf).await?;
        }
        ATYP_DOMAIN => {
            let mut dlen = [0u8; 1];
            r.read_exact(&mut dlen).await?;
            let mut buf = vec![0u8; dlen[0] as usize + 2];
            r.read_exact(&mut buf).await?;
        }
        other => bail!("invalid SOCKS5 ATYP {other:#x} in Trojan UDP packet"),
    }
    Ok(())
}

/// Build the Trojan request header:
/// `[hex(SHA224(password)): 56B][\r\n][cmd: 1B][SOCKS5_ADDR][\r\n]`
pub fn build_request_header(pass_hash: &[u8; 56], cmd: u8, target: &TargetAddr) -> Result<Vec<u8>> {
    let mut h = Vec::with_capacity(96);
    h.extend_from_slice(pass_hash);
    h.extend_from_slice(b"\r\n");
    h.push(cmd);
    encode_socks5_addr(target, &mut h)?;
    h.extend_from_slice(b"\r\n");
    Ok(h)
}

struct TrojanUdpConn {
    tx: mpsc::Sender<Vec<u8>>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for TrojanUdpConn {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[async_trait]
impl PacketConn for TrojanUdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| anyhow!("trojan udp uplink closed"))
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("trojan udp downlink closed"))
    }
}

/// Wrap an already-dialed transport `BoxStream` as a Trojan TCP stream.
pub async fn wrap_trojan_tcp(mut stream: BoxStream, header: &[u8]) -> Result<BoxStream> {
    stream.write_all(header).await?;
    stream.flush().await?;
    Ok(stream)
}

/// Wrap an already-dialed transport `BoxStream` as a Trojan UDP session.
pub async fn wrap_trojan_udp(
    mut stream: BoxStream,
    header: &[u8],
    target: TargetAddr,
) -> Result<BoxPacketConn> {
    stream.write_all(header).await?;
    stream.flush().await?;

    let mut addr_prefix = Vec::with_capacity(32);
    encode_socks5_addr(&target, &mut addr_prefix)?;

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(32);
    let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(32);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    let up_task = tokio::spawn(async move {
        while let Some(pkt) = up_rx.recv().await {
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            let mut frame = Vec::with_capacity(addr_prefix.len() + 4 + pkt.len());
            frame.extend_from_slice(&addr_prefix);
            frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(&pkt);
            if net_w.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = net_w.shutdown().await;
    });

    let dn_task = tokio::spawn(async move {
        loop {
            if skip_socks5_addr(&mut net_r).await.is_err() {
                break;
            }
            let mut hdr = [0u8; 4]; // [len: u16 BE][\r\n]
            if net_r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            if hdr[2] != b'\r' || hdr[3] != b'\n' {
                break;
            }
            let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let mut pkt = vec![0u8; len];
            if net_r.read_exact(&mut pkt).await.is_err() {
                break;
            }
            if dn_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });

    Ok(Box::new(TrojanUdpConn {
        tx: up_tx,
        rx: AsyncMutex::new(dn_rx),
        tasks: [up_task, dn_task],
    }))
}

pub struct TrojanOutbound {
    tag: String,
    server_addr: SocketAddr,
    server_host: String,
    pass_hash: [u8; 56],
    security: SecurityConfig,
    transport: TransportConfig,
    bind_iface: Option<String>,
}

impl TrojanOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        server_addr: SocketAddr,
        server_host: String,
        password: &str,
        security: SecurityConfig,
        transport: TransportConfig,
        bind_iface: Option<String>,
    ) -> Self {
        Self {
            tag,
            server_addr,
            server_host,
            pass_hash: password_hash(password),
            security,
            transport,
            bind_iface,
        }
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let stream = dial_transport(
            self.server_addr,
            &self.server_host,
            self.bind_iface.as_deref(),
            &self.security,
            &self.transport,
        )
        .await?;
        let header = build_request_header(&self.pass_hash, CMD_TCP, target)?;
        wrap_trojan_tcp(stream, &header).await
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
        let header = build_request_header(&self.pass_hash, CMD_UDP, target)?;
        wrap_trojan_udp(stream, &header, target.clone()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_matches_rfc_sha224_hex() {
        // Known SHA-224("") = d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f
        let h = password_hash("");
        assert_eq!(
            std::str::from_utf8(&h).unwrap(),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
    }

    #[tokio::test]
    async fn trojan_tcp_and_udp_wire_roundtrip() {
        let ph = password_hash("test-secret-password");

        // 1. TCP
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let target = TargetAddr::from_host_port("example.com", 443);
        let hdr = build_request_header(&ph, CMD_TCP, &target).unwrap();
        let srv = tokio::spawn(async move {
            let mut h = vec![0u8; 56 + 2 + 1 + 1 + 1 + 11 + 2 + 2];
            s_io.read_exact(&mut h).await.unwrap();
            assert_eq!(&h[..56], &ph);
            assert_eq!(&h[56..58], b"\r\n");
            assert_eq!(h[58], CMD_TCP);
            assert_eq!(h[59], ATYP_DOMAIN);
            assert_eq!(h[60], 11);
            assert_eq!(&h[61..72], b"example.com");
            assert_eq!(u16::from_be_bytes([h[72], h[73]]), 443);
            assert_eq!(&h[74..76], b"\r\n");

            let mut msg = [0u8; 4];
            s_io.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            s_io.write_all(b"pong").await.unwrap();
            s_io.shutdown().await.unwrap();
        });
        let mut s = wrap_trojan_tcp(Box::new(c_io), &hdr).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        srv.await.unwrap();

        // 2. UDP
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let target = TargetAddr::from_host_port("1.1.1.1", 53);
        let hdr = build_request_header(&ph, CMD_UDP, &target).unwrap();
        let srv = tokio::spawn(async move {
            let mut h = vec![0u8; 56 + 2 + 1 + 1 + 4 + 2 + 2];
            s_io.read_exact(&mut h).await.unwrap();
            assert_eq!(&h[..56], &ph);
            assert_eq!(h[58], CMD_UDP);
            assert_eq!(h[59], ATYP_IPV4);

            // Read 1 Trojan UDP packet: [atyp(1)+ip(4)+port(2)][len(2)][\r\n][payload]
            let mut pkt_hdr = [0u8; 11];
            s_io.read_exact(&mut pkt_hdr).await.unwrap();
            assert_eq!(pkt_hdr[0], ATYP_IPV4);
            assert_eq!(&pkt_hdr[1..5], &[1, 1, 1, 1]);
            assert_eq!(u16::from_be_bytes([pkt_hdr[5], pkt_hdr[6]]), 53);
            let plen = u16::from_be_bytes([pkt_hdr[7], pkt_hdr[8]]) as usize;
            assert_eq!(&pkt_hdr[9..11], b"\r\n");
            let mut payload = vec![0u8; plen];
            s_io.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"dns-q");

            // Reply with 1 Trojan UDP packet
            let mut reply = vec![ATYP_IPV4, 1, 1, 1, 1, 0, 53, 0, 5, b'\r', b'\n'];
            reply.extend_from_slice(b"dns-r");
            s_io.write_all(&reply).await.unwrap();
        });
        let udp = wrap_trojan_udp(Box::new(c_io), &hdr, target).await.unwrap();
        udp.send(b"dns-q").await.unwrap();
        assert_eq!(udp.recv().await.unwrap(), b"dns-r");
        srv.await.unwrap();
    }
}
